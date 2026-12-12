/* scalpel_binary.c - ELF32/64, PE32/PE32+, Mach-O 32/64/fat parsing.
   First-party C99. Every multi-byte read goes through rd16/rd32/rd64
   with explicit bounds checks, so malformed files cannot over-read. */
#include "scalpel_binary.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool in_range(size_t len, size_t off, size_t n) {
    return off <= len && n <= len - off;
}
static uint16_t rd16(const uint8_t *d, size_t len, size_t off, bool le) {
    if (!in_range(len, off, 2)) return 0;
    return le ? (uint16_t)(d[off] | (d[off + 1] << 8))
              : (uint16_t)((d[off] << 8) | d[off + 1]);
}
static uint32_t rd32(const uint8_t *d, size_t len, size_t off, bool le) {
    if (!in_range(len, off, 4)) return 0;
    if (le) return (uint32_t)d[off] | ((uint32_t)d[off + 1] << 8) |
                   ((uint32_t)d[off + 2] << 16) | ((uint32_t)d[off + 3] << 24);
    return ((uint32_t)d[off] << 24) | ((uint32_t)d[off + 1] << 16) |
           ((uint32_t)d[off + 2] << 8) | (uint32_t)d[off + 3];
}
static uint64_t rd64(const uint8_t *d, size_t len, size_t off, bool le) {
    if (!in_range(len, off, 8)) return 0;
    if (le) return (uint64_t)rd32(d, len, off, true) | ((uint64_t)rd32(d, len, off + 4, true) << 32);
    return ((uint64_t)rd32(d, len, off, false) << 32) | (uint64_t)rd32(d, len, off + 4, false);
}
static void copy_name(char *dst, size_t cap, const uint8_t *strtab, size_t strtab_len, size_t off) {
    size_t i = 0;
    if (!dst || cap == 0) return;
    if (!strtab || off >= strtab_len) { dst[0] = '\0'; return; }
    while (off + i < strtab_len && strtab[off + i] && i + 1 < cap) {
        dst[i] = (char)strtab[off + i];
        i++;
    }
    dst[i] = '\0';
}

static BinSection *add_section(BinaryFile *b) {
    BinSection *s;
    if (b->nsec >= b->sec_cap) {
        int nc = b->sec_cap ? b->sec_cap * 2 : 16;
        BinSection *ns;
        if (nc <= b->sec_cap || (size_t)nc > SIZE_MAX / sizeof(BinSection)) return NULL;
        ns = (BinSection *)realloc(b->secs, (size_t)nc * sizeof(BinSection));
        if (!ns) return NULL;
        b->secs = ns; b->sec_cap = nc;
    }
    s = &b->secs[b->nsec++];
    memset(s, 0, sizeof *s);
    return s;
}
static BinSymbol *add_symbol(BinaryFile *b) {
    BinSymbol *s;
    if (b->nsym >= b->sym_cap) {
        int nc = b->sym_cap ? b->sym_cap * 2 : 32;
        BinSymbol *ns;
        if (nc <= b->sym_cap || (size_t)nc > SIZE_MAX / sizeof(BinSymbol)) return NULL;
        ns = (BinSymbol *)realloc(b->syms, (size_t)nc * sizeof(BinSymbol));
        if (!ns) return NULL;
        b->syms = ns; b->sym_cap = nc;
    }
    s = &b->syms[b->nsym++];
    memset(s, 0, sizeof *s);
    return s;
}

void binary_free(BinaryFile *b) {
    if (!b) return;
    free(b->data); b->data = NULL; b->len = 0;
    free(b->secs); b->secs = NULL; b->nsec = b->sec_cap = 0;
    free(b->syms); b->syms = NULL; b->nsym = b->sym_cap = 0;
    free(b->pdata); b->pdata = NULL; b->npdata = 0;
    free(b->fstarts); b->fstarts = NULL; b->nfstarts = 0;
}

bool binary_save(const BinaryFile *b, const char *alt_path) {
    const char *path = alt_path ? alt_path : b->path;
    FILE *f;
    if (!b->data || !path || !path[0]) return false;
    f = fopen(path, "wb");
    if (!f) return false;
    if (b->len > 0 && fwrite(b->data, 1, b->len, f) != b->len) { fclose(f); return false; }
    return fclose(f) == 0;
}

const char *binary_format_name(BinFormat f) {
    switch (f) {
    case BIN_ELF64: return "ELF 64-bit";
    case BIN_ELF32: return "ELF 32-bit";
    case BIN_PE64:  return "PE32+ (x64)";
    case BIN_PE32:  return "PE32";
    case BIN_MACHO64: return "Mach-O 64";
    case BIN_MACHO32: return "Mach-O 32";
    case BIN_FAT:   return "Mach-O universal";
    case BIN_COFF:  return "COFF object";
    case BIN_RAW:   return "raw binary";
    default:        return "unknown";
    }
}
const char *binary_arch_name(BinArch a) {
    switch (a) {
    case ARCH_X86_64: return "x86-64";
    case ARCH_X86:    return "x86";
    case ARCH_ARM64:  return "ARM64";
    case ARCH_ARM:    return "ARM";
    default:          return "unknown";
    }
}

/* Non-allocated ELF sections (symtab/strtab at VA 0) have no runtime
   address: skip them in VA lookups so the NULL page does not alias
   file metadata. The skip only applies when some section IS allocated,
   so flagless oddball binaries keep today's behavior. */
static bool sec_mapped_for_va(const BinaryFile *b, int idx) {
    int i;
    if (b->secs[idx].flags & BIN_SEC_ALLOC) return true;
    for (i = 0; i < b->nsec; i++)
        if (b->secs[i].flags & BIN_SEC_ALLOC) return false;
    return true;
}
/* Overflow-safe span test: hostile vaddr+span may wrap past 2^64. */
static bool va_in_span(uint64_t va, uint64_t base, uint64_t span) {
    return va >= base && va - base < span;
}
bool binary_va_to_off(const BinaryFile *b, uint64_t va, size_t *out_off) {
    int i;
    for (i = 0; i < b->nsec; i++) {
        const BinSection *s = &b->secs[i];
        uint64_t span = s->file_size ? s->file_size : s->mem_size;
        if (span == 0) continue;
        if (!sec_mapped_for_va(b, i)) continue;
        if (va_in_span(va, s->vaddr, span)) {
            uint64_t rel = va - s->vaddr;
            if (rel <= (uint64_t)b->len && s->file_off <= (uint64_t)b->len - rel) {
                if (out_off) *out_off = (size_t)(s->file_off + rel);
                return true;
            }
        }
    }
    /* VAs below the first section (headers) map 1:1 in most layouts:
       only accept them when they land inside the file image itself. */
    if (b->image_base && va >= b->image_base && va - b->image_base < (uint64_t)b->len) {
        if (out_off) *out_off = (size_t)(va - b->image_base);
        return true;
    }
    if (va < (uint64_t)b->len && b->nsec == 0) { if (out_off) *out_off = (size_t)va; return true; }
    return false;
}
bool binary_off_to_va(const BinaryFile *b, size_t off, uint64_t *out_va) {
    int i;
    for (i = 0; i < b->nsec; i++) {
        const BinSection *s = &b->secs[i];
        if (s->file_size == 0) continue;
        if (va_in_span((uint64_t)off, s->file_off, s->file_size)) {
            if (out_va) *out_va = s->vaddr + ((uint64_t)off - s->file_off);
            return true;
        }
    }
    if (b->image_base && (uint64_t)off < (uint64_t)b->len) {
        /* header region before the first section */
        if (out_va) *out_va = b->image_base + (uint64_t)off;
        return true;
    }
    if (b->nsec == 0 && (uint64_t)off < (uint64_t)b->len) {
        if (out_va) *out_va = (uint64_t)off;
        return true;
    }
    return false;
}
const BinSection *binary_section_at_off(const BinaryFile *b, size_t off) {
    int i;
    for (i = 0; i < b->nsec; i++) {
        const BinSection *s = &b->secs[i];
        if (s->file_size && va_in_span((uint64_t)off, s->file_off, s->file_size)) return s;
    }
    return NULL;
}
const BinSection *binary_section_at_va(const BinaryFile *b, uint64_t va) {
    int i;
    for (i = 0; i < b->nsec; i++) {
        const BinSection *s = &b->secs[i];
        uint64_t span = s->mem_size ? s->mem_size : s->file_size;
        if (!sec_mapped_for_va(b, i)) continue;
        if (va_in_span(va, s->vaddr, span)) return s;
    }
    return NULL;
}
const BinSymbol *binary_symbol_at(const BinaryFile *b, uint64_t va) {
    int i;
    const BinSymbol *inside = NULL;
    for (i = 0; i < b->nsym; i++) {
        const BinSymbol *s = &b->syms[i];
        if (!s->defined || s->addr == 0) continue;
        if (s->addr == va) return s;
        if (s->size && va_in_span(va, s->addr, s->size)) inside = s;
    }
    return inside;
}

/* ---------------- ELF ---------------- */
/* Section-header offset for index idx, in overflow-checked uint64 math.
   False when the offset lies past the buffer (callers stop scanning). */
static bool elf_shdr_off(size_t len, uint64_t shoff, uint64_t idx, uint32_t entsize, size_t *out) {
    uint64_t o;
    if (entsize == 0) return false;
    if (idx > (UINT64_MAX - shoff) / (uint64_t)entsize) return false;
    o = shoff + idx * (uint64_t)entsize;
    if (o > (uint64_t)len) return false;
    *out = (size_t)o;
    return true;
}
/* Decode one DW_EH_PE-encoded value from .eh_frame_hdr bytes.
   sec_va/sec_off locate the section (datarel base / pcrel field VAs).
   Supports abs/udata2/4/8/sdata2/4/8/absptr formats with abs, pcrel
   and datarel applications; anything else (or truncation) fails. */
static bool eh_read_enc(const BinaryFile *b, const uint8_t *h, size_t hsize,
                        uint64_t sec_va, size_t sec_off, size_t *pos,
                        uint8_t enc, uint64_t *out) {
    uint8_t fmt = (uint8_t)(enc & 0x0Fu), app = (uint8_t)(enc & 0xF0u);
    size_t p = *pos, need;
    uint64_t v = 0;
    bool is_signed = false;
    switch (fmt) {
    case 0x02: case 0x0A: need = 2; break;
    case 0x03: case 0x0B: need = 4; break;
    case 0x04: case 0x0C: need = 8; break;
    case 0x00: need = b->is64 ? 8 : 4; break; /* absptr */
    default: return false;
    }
    if (fmt == 0x0A || fmt == 0x0B || fmt == 0x0C) is_signed = true;
    if (p + need > hsize || !in_range(b->len, sec_off + p, need)) return false;
    if (need == 2) v = rd16(h, hsize, p, b->little_endian);
    else if (need == 4) v = rd32(h, hsize, p, b->little_endian);
    else v = rd64(h, hsize, p, b->little_endian);
    if (is_signed) {
        if (need == 2) v = (uint64_t)(int64_t)(int16_t)v;
        else if (need == 4) v = (uint64_t)(int64_t)(int32_t)v;
        else v = (uint64_t)(int64_t)v;
    }
    switch (app) {
    case 0x00: break;                  /* absolute */
    case 0x10: v += sec_va + p; break; /* pcrel: this field's VA */
    case 0x30: v += sec_va; break;     /* datarel: section base */
    default: return false;
    }
    *pos = p + need;
    if (out) *out = v;
    return true;
}
/* Append one name to a '; '-joined string list (b->libs for Mach-O load
   commands / ELF DT_NEEDED, b->rpath for LC_RPATH / DT_RUNPATH).
   Non-printable/empty names and would-be overflow past the buffer are
   dropped. */
static void strlist_append(char *dst, size_t dstsz, const char *name, size_t maxlen) {
    size_t cur_len, q = 0;
    if (!maxlen || !name[0] || (uint8_t)name[0] < 32 || (uint8_t)name[0] >= 127) return;
    cur_len = strlen(dst);
    if (cur_len && cur_len + 2 < dstsz) {
        dst[cur_len++] = ';';
        dst[cur_len++] = ' ';
        dst[cur_len] = '\0';
    }
    while (q < maxlen && name[q] && cur_len + q + 1 < dstsz) {
        uint8_t c = (uint8_t)name[q];
        if (c < 32 || c >= 127) break;
        dst[cur_len + q++] = (char)c;
    }
    dst[cur_len + q] = '\0';
}
static void libs_append(BinaryFile *b, const char *name, size_t maxlen) {
    strlist_append(b->libs, sizeof b->libs, name, maxlen);
}
/* Version name for a .dynsym versym index: walks the VERDEF list
   (is_def) matching vd_ndx, or the VERNEED list (undefined symbols)
   matching a vernaux vna_other. Names are dynstr offsets. Bounded
   walk; false when absent or malformed. */
static bool elf_ver_name(const uint8_t *d, size_t len, bool le,
                         const uint8_t *strtab, size_t strtab_len,
                         size_t list_off, uint32_t count, uint16_t ndx,
                         bool is_def, char *out, size_t outsz) {
    size_t pos = list_off;
    uint32_t k;
    if (count > 4096) count = 4096;
    for (k = 0; k < count; k++) {
        uint32_t aux, next;
        if (is_def) {
            if (!in_range(len, pos, 20)) return false;
            if (rd16(d, len, pos + 4, le) == ndx) {
                aux = rd32(d, len, pos + 12, le);
                if (!aux || !in_range(len, pos + aux, 8)) return false;
                copy_name(out, outsz, strtab, strtab_len, rd32(d, len, pos + aux, le));
                return out[0] != '\0';
            }
            next = rd32(d, len, pos + 16, le);
        } else {
            size_t apos;
            uint32_t ak;
            if (!in_range(len, pos, 16)) return false;
            aux = rd32(d, len, pos + 8, le);
            apos = pos + aux;
            for (ak = 0; aux && ak < 4096 && in_range(len, apos, 20); ak++) {
                uint32_t anext;
                if (rd16(d, len, apos + 8, le) == ndx) {
                    copy_name(out, outsz, strtab, strtab_len, rd32(d, len, apos + 12, le));
                    return out[0] != '\0';
                }
                anext = rd32(d, len, apos + 16, le);
                if (!anext) break;
                apos += anext;
            }
            next = rd32(d, len, pos + 12, le);
        }
        if (!next) break;
        pos += next;
    }
    return false;
}
static void parse_elf(BinaryFile *b) {
    const uint8_t *d = b->data; size_t len = b->len;
    bool le = b->little_endian;
    bool is64 = b->is64;
    uint64_t entry = 0, shoff = 0;
    uint64_t nsec = 0;
    uint32_t shentsize = 0, shstrndx = 0;
    uint16_t etype = 0;
    uint64_t load_base = 0;
    int have_load = 0;
    const uint8_t *shstrtab = NULL; size_t shstrtab_len = 0;
    uint64_t i;

    if (is64) {
        if (len < 64) { snprintf(b->load_error, sizeof b->load_error, "truncated ELF64 header"); return; }
        b->arch = (BinArch)(0); /* set from machine below */
        {
            uint16_t machine = rd16(d, len, 18, le);
            entry  = rd64(d, len, 24, le);
            shoff  = rd64(d, len, 40, le);
            shentsize = rd16(d, len, 58, le);
            nsec = rd16(d, len, 60, le);
            shstrndx = rd16(d, len, 62, le);
            if (machine == 62) b->arch = ARCH_X86_64;
            else if (machine == 183) b->arch = ARCH_ARM64;
            else if (machine == 3) b->arch = ARCH_X86;
            else if (machine == 40) b->arch = ARCH_ARM;
        }
    } else {
        if (len < 52) { snprintf(b->load_error, sizeof b->load_error, "truncated ELF32 header"); return; }
        {
            uint16_t machine = rd16(d, len, 18, le);
            entry  = rd32(d, len, 24, le);
            shoff  = rd32(d, len, 32, le);
            shentsize = rd16(d, len, 46, le);
            nsec = rd16(d, len, 48, le);
            shstrndx = rd16(d, len, 50, le);
            if (machine == 62) b->arch = ARCH_X86_64;
            else if (machine == 183) b->arch = ARCH_ARM64;
            else if (machine == 3) b->arch = ARCH_X86;
            else if (machine == 40) b->arch = ARCH_ARM;
        }
    }
    b->entry = entry;
    etype = rd16(d, len, 16, le);
    if (etype == 2 || etype == 3) { /* ET_EXEC/ET_DYN: lowest PT_LOAD vaddr is the image base */
        uint64_t phoff = is64 ? rd64(d, len, 32, le) : (uint64_t)rd32(d, len, 28, le);
        uint32_t phentsize = is64 ? rd16(d, len, 54, le) : rd16(d, len, 42, le);
        uint64_t phnum = is64 ? rd16(d, len, 56, le) : rd16(d, len, 44, le);
        uint64_t want = (is64 ? 56u : 32u);
        if (phnum == 0xFFFFu && shoff && shoff <= (uint64_t)len)
            phnum = is64 ? rd32(d, len, (size_t)shoff + 44, le) : rd32(d, len, (size_t)shoff + 28, le);
        if (phentsize >= want) {
            uint64_t pi;
            for (pi = 0; pi < phnum; pi++) {
                size_t po = (size_t)(phoff + pi * phentsize);
                if (!in_range(len, po, (size_t)want)) break;
                if (rd32(d, len, po, le) == 1) { /* PT_LOAD */
                    uint64_t va = is64 ? rd64(d, len, po + 16, le) : rd32(d, len, po + 8, le);
                    if (!have_load || va < load_base) load_base = va;
                    have_load = 1;
                }
            }
        }
    }
    if (shoff == 0 || shentsize == 0) { snprintf(b->load_error, sizeof b->load_error, "ELF has no section table"); return; }
    if ((uint64_t)shentsize < (is64 ? 64u : 40u)) return;
    /* Extended numbering (gABI): real section count lives in sh_size of
       section 0 when e_shnum == 0; real SHSTRTAB index in its sh_link
       when e_shstrndx == SHN_XINDEX (0xffff). rd* bounds-check, so a
       bogus shoff simply yields zeros and the loops below stop. */
    if ((nsec == 0 || shstrndx == 0xFFFFu) && shoff <= (uint64_t)len) {
        size_t s0 = (size_t)shoff;
        if (nsec == 0)
            nsec = is64 ? rd64(d, len, s0 + 32, le) : (uint64_t)rd32(d, len, s0 + 20, le);
        if (shstrndx == 0xFFFFu)
            shstrndx = is64 ? rd32(d, len, s0 + 40, le) : rd32(d, len, s0 + 24, le);
    }
    if (nsec == 0) return;

    /* locate the section-name string table first */
    {
        size_t so = 0;
        if (elf_shdr_off(len, shoff, shstrndx, shentsize, &so) && in_range(len, so, shentsize)) {
            uint64_t soff, ssize;
            if (is64) { soff = rd64(d, len, so + 24, le); ssize = rd64(d, len, so + 32, le); }
            else      { soff = rd32(d, len, so + 16, le); ssize = rd32(d, len, so + 20, le); }
            if (in_range(len, (size_t)soff, (size_t)ssize)) {
                shstrtab = d + soff; shstrtab_len = (size_t)ssize;
            }
        }
    }
    for (i = 0; i < nsec; i++) {
        size_t so = 0;
        BinSection *s;
        uint32_t name_idx, type, flags;
        uint64_t addr, off, size;
        if (!elf_shdr_off(len, shoff, i, shentsize, &so)) break;
        if (!in_range(len, so, shentsize)) break;
        if (is64) {
            name_idx = rd32(d, len, so + 0, le);
            type     = rd32(d, len, so + 4, le);
            flags    = rd32(d, len, so + 8, le);
            addr     = rd64(d, len, so + 16, le);
            off      = rd64(d, len, so + 24, le);
            size     = rd64(d, len, so + 32, le);
        } else {
            name_idx = rd32(d, len, so + 0, le);
            type     = rd32(d, len, so + 4, le);
            flags    = rd32(d, len, so + 8, le);
            addr     = rd32(d, len, so + 12, le);
            off      = rd32(d, len, so + 16, le);
            size     = rd32(d, len, so + 20, le);
        }
        if (type == 0 && i == 0) continue; /* SHT_NULL */
        s = add_section(b);
        if (!s) break;
        copy_name(s->name, sizeof s->name, shstrtab, shstrtab_len, name_idx);
        s->vaddr = addr;
        s->file_off = off;
        s->file_size = (type == 8) ? 0 : size; /* SHT_NOBITS: memory only */
        s->mem_size = size;
        s->flags = BIN_SEC_READ;
        if (flags & 0x4) s->flags |= BIN_SEC_EXEC;   /* SHF_EXECINSTR */
        if (flags & 0x1) s->flags |= BIN_SEC_WRITE;  /* SHF_WRITE */
        if (flags & 0x2) s->flags |= BIN_SEC_ALLOC;  /* SHF_ALLOC: has a runtime VA */
        if (i == 0 && b->image_base == 0) b->image_base = addr;
    }
    if (have_load) b->image_base = load_base; /* PT_LOAD base wins over section VA hint */
    if (b->nsec > 0 && b->image_base == 0) {
        /* ELF has no image base field; use lowest section VA as a hint
           only for header VA display, entry stays absolute. */
        uint64_t low = UINT64_MAX; int k;
        for (k = 0; k < b->nsec; k++) if (b->secs[k].vaddr && b->secs[k].vaddr < low) low = b->secs[k].vaddr;
        b->image_base = (low != UINT64_MAX) ? low : 0;
    }
    int dyn_sec = -1; /* section index of the SHT_DYNSYM, for PLT naming below */
    size_t dyn_symoff = 0, dyn_syment = 0, dyn_stroff = 0, dyn_strsize = 0;
    /* DT_VERSYM/VERDEF/VERNEED locations for symbol version suffixes */
    size_t versym_off = 0, verdef_off = 0, verneed_off = 0;
    uint32_t verdefnum = 0, verneednum = 0;
    uint64_t dt_init_va = 0, dt_fini_va = 0;
    uint64_t dyn_strtab_va = 0, dyn_rpath_off = 0;
    int have_rpath = 0;
    uint64_t dyn_soname_off = 0;
    int have_soname = 0;
    int have_versym = 0, have_verdef = 0, have_verneed = 0;
    {
        uint64_t phoff = is64 ? rd64(d, len, 32, le) : rd32(d, len, 28, le);
        uint32_t phentsize = is64 ? rd16(d, len, 54, le) : rd16(d, len, 42, le);
        uint64_t phnum = is64 ? rd16(d, len, 56, le) : rd16(d, len, 44, le);
        uint32_t want = is64 ? 56u : 32u;
        uint64_t pi;
        if (phentsize >= want) {
            for (pi = 0; pi < phnum && pi < 4096; pi++) {
                size_t po = (size_t)(phoff + pi * phentsize);
                uint64_t doff, dsz, ei, stride = is64 ? 16 : 8;
                uint64_t versym_va = 0, verdef_va = 0, verneed_va = 0;
                if (!in_range(len, po, want)) break;
                if (rd32(d, len, po, le) != 2) continue; /* PT_DYNAMIC */
                doff = is64 ? rd64(d, len, po + 8, le) : rd32(d, len, po + 4, le);
                dsz = is64 ? rd64(d, len, po + 32, le) : rd32(d, len, po + 16, le);
                for (ei = 0; ei * stride + stride <= dsz; ei++) {
                    size_t eo = (size_t)doff + (size_t)ei * stride;
                    uint64_t tag, val;
                    if (!in_range(len, eo, stride)) break;
                    tag = is64 ? rd64(d, len, eo, le) : rd32(d, len, eo, le);
                    if (tag == 0) break;
                    val = is64 ? rd64(d, len, eo + 8, le) : rd32(d, len, eo + 4, le);
                    if (tag == 0x6ffffff0u) versym_va = val;
                    else if (tag == 0x6ffffffcu) verdef_va = val;
                    else if (tag == 0x6ffffffdu) verdefnum = (uint32_t)val;
                    else if (tag == 0x6ffffffeu) verneed_va = val;
                    else if (tag == 0x6fffffffu) verneednum = (uint32_t)val;
                    else if (tag == 12) dt_init_va = val;   /* DT_INIT */
                    else if (tag == 13) dt_fini_va = val;   /* DT_FINI */
                    else if (tag == 5) dyn_strtab_va = val; /* DT_STRTAB */
                    else if (tag == 15 || tag == 29) { dyn_rpath_off = val; have_rpath = 1; } /* DT_RPATH/DT_RUNPATH */
                    else if (tag == 14) { dyn_soname_off = val; have_soname = 1; } /* DT_SONAME */
                }
                if (versym_va) have_versym = binary_va_to_off(b, versym_va, &versym_off);
                if (verdef_va) have_verdef = binary_va_to_off(b, verdef_va, &verdef_off);
                if (verneed_va) have_verneed = binary_va_to_off(b, verneed_va, &verneed_off);
                if (have_rpath && dyn_strtab_va) {
                    size_t soff2 = 0;
                    if (binary_va_to_off(b, dyn_strtab_va, &soff2) &&
                        soff2 <= len && dyn_rpath_off <= (uint64_t)(len - soff2))
                        strlist_append(b->rpath, sizeof b->rpath,
                                       (const char *)d + soff2 + (size_t)dyn_rpath_off,
                                       len - soff2 - (size_t)dyn_rpath_off);
                }
                if (have_soname && dyn_strtab_va && !b->soname[0]) {
                    size_t soff3 = 0;
                    if (binary_va_to_off(b, dyn_strtab_va, &soff3) && soff3 <= len)
                        copy_name(b->soname, sizeof b->soname, d + soff3, len - soff3,
                                  (uint32_t)dyn_soname_off);
                }
                break; /* first PT_DYNAMIC wins */
            }
        }
    }
    /* symbols from SHT_SYMTAB (2) and SHT_DYNSYM (11) */
    for (i = 0; i < nsec; i++) {
        size_t so = 0;
        uint32_t type;
        uint64_t stroff = 0, strsize = 0, symoff, syment, symsize, nsyms, j;
        const uint8_t *strtab = NULL; size_t strtab_len = 0;
        if (!elf_shdr_off(len, shoff, i, shentsize, &so)) break;
        if (!in_range(len, so, shentsize)) break;
        type = rd32(d, len, so + 4, le);
        if (type != 2 && type != 11) continue;
        if (is64) {
            symoff = rd64(d, len, so + 24, le); symsize = rd64(d, len, so + 32, le);
            syment = rd64(d, len, so + 56, le);
            { uint32_t link = rd32(d, len, so + 40, le);
              size_t lo = 0;
              if (elf_shdr_off(len, shoff, link, shentsize, &lo) && in_range(len, lo, shentsize)) {
                  stroff = rd64(d, len, lo + 24, le); strsize = rd64(d, len, lo + 32, le);
                  if (in_range(len, (size_t)stroff, (size_t)strsize)) { strtab = d + stroff; strtab_len = (size_t)strsize; }
              } }
        } else {
            symoff = rd32(d, len, so + 16, le); symsize = rd32(d, len, so + 20, le);
            syment = rd32(d, len, so + 36, le);
            { uint32_t link = rd32(d, len, so + 24, le);
              size_t lo = 0;
              if (elf_shdr_off(len, shoff, link, shentsize, &lo) && in_range(len, lo, shentsize)) {
                  stroff = rd32(d, len, lo + 16, le); strsize = rd32(d, len, lo + 20, le);
                  if (in_range(len, (size_t)stroff, (size_t)strsize)) { strtab = d + stroff; strtab_len = (size_t)strsize; }
              } }
        }
        /* a short entsize would under-serve the fixed struct reads below */
        if (syment < (uint64_t)(is64 ? 24 : 16)) syment = (uint64_t)(is64 ? 24 : 16);
        if (type == 11 && dyn_sec < 0 && strtab) { /* first usable .dynsym */
            dyn_sec = (int)i;
            dyn_symoff = (size_t)symoff; dyn_syment = (size_t)syment;
            dyn_stroff = (size_t)stroff; dyn_strsize = (size_t)strsize;
        }
        nsyms = symsize / syment;
        if (nsyms > 100000) nsyms = 100000;
        for (j = 0; j < nsyms; j++) {
            size_t eo = (size_t)symoff + (size_t)j * (size_t)syment;
            BinSymbol *sym;
            uint32_t name_idx; uint8_t info; uint64_t addr, size;
            if (!in_range(len, eo, (size_t)syment)) break;
            if (is64) {
                name_idx = rd32(d, len, eo + 0, le);
                info = (uint8_t)rd16(d, len, eo + 4, le);
                addr = rd64(d, len, eo + 8, le);
                size = rd64(d, len, eo + 16, le);
            } else {
                name_idx = rd32(d, len, eo + 0, le);
                addr = rd32(d, len, eo + 4, le);
                size = rd32(d, len, eo + 8, le);
                info = d[eo + 12];
            }
            if (name_idx == 0) continue;
            sym = add_symbol(b);
            if (!sym) break;
            copy_name(sym->name, sizeof sym->name, strtab, strtab_len, name_idx);
            if (type == 11 && dyn_sec == (int)i && have_versym && strtab &&
                in_range(len, versym_off + (size_t)j * 2, 2)) {
                /* .gnu.version suffix: @@VER for the default defined
                   version, @VER otherwise (VERDEF / VERNEED by definedness) */
                uint16_t vs = rd16(d, len, versym_off + (size_t)j * 2, le);
                uint16_t ndx = (uint16_t)(vs & 0x7FFF);
                if (ndx >= 2) {
                    uint16_t shndx = is64 ? (uint16_t)rd16(d, len, eo + 6, le)
                                          : (uint16_t)rd16(d, len, eo + 14, le);
                    char vn[48];
                    bool ok = false;
                    if (shndx == 0 && have_verneed)
                        ok = elf_ver_name(d, len, le, strtab, strtab_len, verneed_off, verneednum, ndx, false, vn, sizeof vn);
                    else if (shndx != 0 && have_verdef)
                        ok = elf_ver_name(d, len, le, strtab, strtab_len, verdef_off, verdefnum, ndx, true, vn, sizeof vn);
                    if (ok) {
                        size_t cur = strlen(sym->name);
                        if (cur < sizeof sym->name - 1)
                            snprintf(sym->name + cur, sizeof sym->name - cur,
                                     (shndx != 0 && !(vs & 0x8000)) ? "@@%s" : "@%s", vn);
                    }
                }
            }
            sym->addr = addr; sym->size = size;
            sym->type = info & 0xF;
            sym->defined = (addr != 0);
            if (b->nsym >= 20000) { i = nsec; break; } /* bounded */
        }
    }
    /* PLT stub names (x86/x86-64 ELF: 16-byte PLT0, 16-byte stubs;
       AArch64 ELF: 32-byte PLT0, 16-byte stubs — 24-byte entries when
       the .note.gnu.property FEATURE_1_AND BTI bit is set; without
       that note the first stub must start with adrp x16, so unmarked
       24-byte BTI/PAC entries get no names rather than wrong ones).
       .rel[a].plt entry k names stub k+1 via its .dynsym symbol, so
       call targets in .plt resolve to import names. Iterates section
       headers directly: b->secs indices differ from header indices
       (null section skipped). */
    if (dyn_sec >= 0 && (b->arch == ARCH_X86_64 || b->arch == ARCH_X86 ||
                         b->arch == ARCH_ARM64)) {
        const BinSection *plt = NULL;
        uint64_t plt0 = (b->arch == ARCH_ARM64) ? 32 : 16;
        uint64_t pltstride = 16;
        int plt_ok = 1;
        int pj;
        for (pj = 0; pj < b->nsec; pj++)
            if (!strcmp(b->secs[pj].name, ".plt")) { plt = &b->secs[pj]; break; }
        if (plt && b->arch == ARCH_ARM64) {
            const BinSection *nt = NULL;
            int nj;
            for (nj = 0; nj < b->nsec; nj++)
                if (!strcmp(b->secs[nj].name, ".note.gnu.property")) { nt = &b->secs[nj]; break; }
            if (nt && nt->file_size >= 12 && in_range(len, nt->file_off, 12)) {
                size_t align = is64 ? 8 : 4, noff = 0;
                while (noff + 12 <= nt->file_size &&
                       in_range(len, nt->file_off + noff, 12)) {
                    uint32_t namesz = rd32(d, len, nt->file_off + noff + 0, le);
                    uint32_t descsz = rd32(d, len, nt->file_off + noff + 4, le);
                    uint32_t ntype = rd32(d, len, nt->file_off + noff + 8, le);
                    size_t nameat = noff + 12;
                    size_t descat = nameat + (namesz + align - 1) / align * align;
                    size_t adv = descat + (descsz + align - 1) / align * align;
                    if (ntype == 5 && namesz >= 3 && descat + descsz <= nt->file_size &&
                        in_range(len, nt->file_off + nameat, 3) &&
                        !memcmp(d + nt->file_off + nameat, "GNU", 3)) {
                        size_t poff = descat, pend = descat + descsz;
                        while (poff + 8 <= pend && in_range(len, nt->file_off + poff, 8)) {
                            uint32_t ptype = rd32(d, len, nt->file_off + poff + 0, le);
                            uint32_t pdsz = rd32(d, len, nt->file_off + poff + 4, le);
                            size_t pstep = 8 + (pdsz + align - 1) / align * align;
                            if (ptype == 0xC0000000u && pdsz >= 4 && /* FEATURE_1_AND */
                                poff + 12 <= pend &&
                                in_range(len, nt->file_off + poff + 8, 4) &&
                                (rd32(d, len, nt->file_off + poff + 8, le) & 1u)) /* BTI */
                                pltstride = 24;
                            if (!pstep) break;
                            poff += pstep;
                        }
                    }
                    if (!adv || adv <= noff) break;
                    noff = adv;
                }
            }
            if (pltstride == 24)
                plt_ok = plt->file_size >= plt0 + 4 &&
                         in_range(len, plt->file_off + (size_t)plt0, 4);
            else
                plt_ok = plt->file_size >= plt0 + 4 &&
                         in_range(len, plt->file_off + (size_t)plt0, 4) &&
                         (rd32(d, len, plt->file_off + (size_t)plt0, le) & 0x9F00001Fu) == 0x90000010u;
        }
        if (plt && plt->vaddr && plt_ok) {
            uint64_t si;
            for (si = 0; si < nsec; si++) {
                int is_rela;
                size_t so2 = 0, rentsize, rn, rk, defent;
                uint32_t rlink, rtype;
                uint64_t roff2, rsize;
                char rname[32];
                if (!elf_shdr_off(len, shoff, (size_t)si, shentsize, &so2)) break;
                if (!in_range(len, so2, shentsize)) break;
                rtype = rd32(d, len, so2 + 4, le);
                copy_name(rname, sizeof rname, shstrtab, shstrtab_len, rd32(d, len, so2, le));
                if (!strcmp(rname, ".rela.plt")) is_rela = 1;
                else if (!strcmp(rname, ".rel.plt")) is_rela = 0;
                else continue;
                if (rtype != (is_rela ? 4u : 9u)) continue; /* trust the type, not the name */
                rlink = rd32(d, len, so2 + (is64 ? 40 : 24), le);
                if ((int)rlink != dyn_sec) continue;
                if (is64) {
                    roff2 = rd64(d, len, so2 + 24, le);
                    rsize = rd64(d, len, so2 + 32, le);
                    rentsize = (size_t)rd64(d, len, so2 + 56, le);
                    defent = is_rela ? 24 : 16;
                } else {
                    roff2 = rd32(d, len, so2 + 16, le);
                    rsize = rd32(d, len, so2 + 20, le);
                    rentsize = (size_t)rd32(d, len, so2 + 36, le);
                    defent = is_rela ? 12 : 8;
                }
                if (rentsize < defent) rentsize = defent;
                rn = (size_t)(rsize / rentsize);
                if (rn > 4096) rn = 4096;
                for (rk = 0; rk < rn; rk++) {
                    size_t eo = (size_t)roff2 + rk * rentsize;
                    uint32_t symidx;
                    uint64_t stub;
                    size_t seo, name_idx, noff;
                    BinSymbol *sym;
                    char fname[96];
                    if (!in_range(len, eo, rentsize)) break;
                    symidx = is64 ? (uint32_t)(rd64(d, len, eo + 8, le) >> 32)
                                  : (uint32_t)(rd32(d, len, eo + 4, le) >> 8);
                    if (!symidx) continue;
                    seo = dyn_symoff + (size_t)symidx * dyn_syment;
                    if (!in_range(len, seo, 4)) continue;
                    name_idx = rd32(d, len, seo, le);
                    if (name_idx == 0 || name_idx >= dyn_strsize) continue;
                    noff = dyn_stroff + (size_t)name_idx;
                    fname[0] = '\0';
                    {
                        size_t q = 0, limit = dyn_stroff + dyn_strsize;
                        if (limit > len) limit = len;
                        while (q + 1 < sizeof fname && noff + q < limit) {
                            uint8_t c = d[noff + q];
                            if (!c || c < 32 || c >= 127) break;
                            fname[q++] = (char)c;
                        }
                        fname[q] = '\0';
                    }
                    if (!fname[0]) continue;
                    stub = plt->vaddr + plt0 + (uint64_t)rk * pltstride;
                    if (stub < plt->vaddr || stub - plt->vaddr >= plt->mem_size) continue;
                    sym = add_symbol(b);
                    if (!sym) break;
                    snprintf(sym->name, sizeof sym->name, "%s", fname);
                    sym->addr = stub; sym->type = 2; sym->defined = true; sym->size = 0;
                }
            }
        }
    }
    /* Function-start seeding from .eh_frame_hdr (binary-search table of
       (initial_location, fde_ptr) pairs, encodings from the header
       bytes; GNU ld emits datarel/sdata4 entries + udata4 count).
       Collected into the same fstarts list as Mach-O starts. */
    {
        const BinSection *eh = NULL;
        int ej;
        for (ej = 0; ej < b->nsec; ej++)
            if (!strcmp(b->secs[ej].name, ".eh_frame_hdr")) { eh = &b->secs[ej]; break; }
        if (eh && eh->vaddr && eh->file_size >= 4 && in_range(len, eh->file_off, 4)) {
            const uint8_t *h = d + eh->file_off;
            size_t hsize = eh->file_size, pos = 4;
            uint64_t fde_count = 0, k;
            uint64_t *arr = NULL;
            int n = 0, cap = 0;
            if (h[0] == 1 &&
                eh_read_enc(b, h, hsize, eh->vaddr, eh->file_off, &pos, h[1], NULL) &&
                eh_read_enc(b, h, hsize, eh->vaddr, eh->file_off, &pos, h[2], &fde_count)) {
                if (fde_count > 262144) fde_count = 262144;
                for (k = 0; k < fde_count; k++) {
                    uint64_t init_loc = 0, fde_ptr = 0;
                    if (!eh_read_enc(b, h, hsize, eh->vaddr, eh->file_off, &pos, h[3], &init_loc)) break;
                    if (!eh_read_enc(b, h, hsize, eh->vaddr, eh->file_off, &pos, h[3], &fde_ptr)) break;
                    if (!init_loc) continue;
                    if (n >= cap) {
                        int nc = cap ? cap * 2 : 1024;
                        uint64_t *na = (uint64_t *)realloc(arr, (size_t)nc * sizeof(uint64_t));
                        if (!na) break;
                        arr = na; cap = nc;
                    }
                    arr[n++] = init_loc;
                }
            }
            if (n) {
                uint64_t *na = (uint64_t *)realloc(b->fstarts, (size_t)(b->nfstarts + n) * sizeof(uint64_t));
                if (na) {
                    memcpy(na + b->nfstarts, arr, (size_t)n * sizeof(uint64_t));
                    b->fstarts = na;
                    b->nfstarts += n;
                }
            }
            free(arr);
        }
    }
    /* .note.gnu.build-id: notes are (namesz, descsz, type) headers with
       name/desc padded to 4 bytes; the "GNU" type-3 descriptor is the
       build-id hash. Hex-encoded (first 32 bytes) for the dump header. */
    {
        const BinSection *nt = NULL;
        int nj;
        for (nj = 0; nj < b->nsec; nj++)
            if (!strcmp(b->secs[nj].name, ".note.gnu.build-id")) { nt = &b->secs[nj]; break; }
        if (nt && nt->file_size >= 16 && in_range(len, nt->file_off, nt->file_size)) {
            size_t nsize = nt->file_size, noff = 0;
            while (noff + 12 <= nsize) {
                size_t hoff = nt->file_off + noff;
                uint32_t namesz = rd32(d, len, hoff + 0, le);
                uint32_t descsz = rd32(d, len, hoff + 4, le);
                uint32_t ntype = rd32(d, len, hoff + 8, le);
                size_t desc_off = hoff + 12 + namesz + ((4u - (namesz & 3u)) & 3u);
                size_t desc_end = desc_off + descsz;
                size_t adv = desc_end + ((4u - (descsz & 3u)) & 3u);
                if (desc_end > nt->file_off + nsize) break;
                if (ntype == 3 && namesz >= 3 &&
                    !memcmp(d + hoff + 12, "GNU", 3)) {
                    static const char hexd[] = "0123456789abcdef";
                    size_t q, dlen = descsz < 32 ? descsz : 32;
                    for (q = 0; q < dlen; q++) {
                        uint8_t c = d[desc_off + q];
                        b->build_id[q * 2] = hexd[c >> 4];
                        b->build_id[q * 2 + 1] = hexd[c & 15];
                    }
                    b->build_id[dlen * 2] = '\0';
                    break;
                }
                if (adv <= nt->file_off + noff) break;
                noff = adv - nt->file_off;
            }
        }
    }
    /* .gnu_debuglink / .gnu_debugaltlink: NUL-terminated debug-file name
       followed by the debug file's CRC32 / build-id (kept unchecked;
       only the name surfaces). */
    {
        static const char *const dnames[2] = { ".gnu_debuglink", ".gnu_debugaltlink" };
        char *ddests[2];
        int di;
        ddests[0] = b->debuglink;
        ddests[1] = b->debugaltlink;
        for (di = 0; di < 2; di++) {
            const BinSection *dl = NULL;
            int dj;
            for (dj = 0; dj < b->nsec; dj++)
                if (!strcmp(b->secs[dj].name, dnames[di])) { dl = &b->secs[dj]; break; }
            if (dl && dl->file_size >= 5 && in_range(len, dl->file_off, dl->file_size)) {
                size_t limit = dl->file_off + dl->file_size, q = 0;
                while (dl->file_off + q < limit && q + 1 < sizeof b->debuglink) {
                    uint8_t c = d[dl->file_off + q];
                    if (!c || c < 32 || c >= 127) break;
                    ddests[di][q++] = (char)c;
                }
                ddests[di][q] = '\0';
            }
        }
    }
    /* Constructor/destructor arrays (.init_array/.preinit_array/
       .fini_array): pointer-sized VAs of pre-main functions become
       <kind>_array_N symbols, skipped when a defined symbol already
       names the address. Relocatable objects carry zeroes here (their
       relocations are unapplied) and are skipped naturally. */
    {
        static const char *const kinds[3] = { "init_array", "preinit_array", "fini_array" };
        static const char *const snames[3] = { ".init_array", ".preinit_array", ".fini_array" };
        int kj;
        for (kj = 0; kj < 3; kj++) {
            const BinSection *as = NULL;
            size_t esz = b->is64 ? 8 : 4;
            uint64_t cnt, k;
            int aj;
            for (aj = 0; aj < b->nsec; aj++)
                if (!strcmp(b->secs[aj].name, snames[kj])) { as = &b->secs[aj]; break; }
            if (!as || !as->file_size) continue;
            cnt = as->file_size / esz;
            if (cnt > 256) cnt = 256;
            for (k = 0; k < cnt; k++) {
                size_t eo = as->file_off + (size_t)k * esz;
                uint64_t va;
                BinSymbol *sym;
                const BinSection *vs;
                int si2, dup = 0;
                if (!in_range(len, eo, esz)) break;
                va = b->is64 ? rd64(d, len, eo, le) : rd32(d, len, eo, le);
                if (!va) continue;
                vs = binary_section_at_va(b, va);
                if (!vs) continue;
                for (si2 = 0; si2 < b->nsym; si2++)
                    if (b->syms[si2].addr == va && b->syms[si2].defined) { dup = 1; break; }
                if (dup) continue;
                sym = add_symbol(b);
                if (!sym) break;
                snprintf(sym->name, sizeof sym->name, "%s_%llu", kinds[kj], (unsigned long long)k);
                sym->addr = va;
                sym->size = 0;
                sym->defined = true;
                sym->type = (vs->flags & BIN_SEC_EXEC) ? 2 : 1;
            }
        }
    }
    /* DT_INIT/DT_FINI: single init/fini function pointers become FUNC
       symbols (they survive stripping when no _init/_fini dynsyms
       remain; deduped against symtab/dynsym names at the same address) */
    {
        static const char *const ifnames[2] = { "_init", "_fini" };
        uint64_t ifvas[2];
        int ii;
        ifvas[0] = dt_init_va; ifvas[1] = dt_fini_va;
        for (ii = 0; ii < 2; ii++) {
            BinSymbol *sym;
            const BinSection *vs;
            int k;
            if (!ifvas[ii]) continue;
            for (k = 0; k < b->nsym; k++)
                if (b->syms[k].addr == ifvas[ii] && !strcmp(b->syms[k].name, ifnames[ii])) break;
            if (k < b->nsym) continue;
            sym = add_symbol(b);
            if (!sym) break;
            snprintf(sym->name, sizeof sym->name, "%s", ifnames[ii]);
            sym->addr = ifvas[ii];
            sym->size = 0;
            sym->defined = true;
            vs = binary_section_at_va(b, ifvas[ii]);
            sym->type = (vs && (vs->flags & BIN_SEC_EXEC)) ? 2 : 1;
        }
    }
    /* DT_NEEDED library names from PT_DYNAMIC (same libs list as
       Mach-O load commands): two passes, since DT_STRTAB may follow
       the DT_NEEDED entries that reference it. */
    {
        uint64_t phoff = is64 ? rd64(d, len, 32, le) : rd32(d, len, 28, le);
        uint32_t phentsize = is64 ? rd16(d, len, 54, le) : rd16(d, len, 42, le);
        uint64_t phnum = is64 ? rd16(d, len, 56, le) : rd16(d, len, 44, le);
        uint32_t want = is64 ? 56u : 32u;
        uint64_t pi;
        if (phentsize >= want) {
            for (pi = 0; pi < phnum && pi < 4096; pi++) {
                size_t po = (size_t)(phoff + pi * phentsize);
                uint64_t doff, dsz, ei, stride = is64 ? 16 : 8;
                uint64_t strtab_va = 0, strsz = 0;
                size_t soff = 0;
                int have_str = 0;
                if (!in_range(len, po, want)) break;
                if (rd32(d, len, po, le) != 2) continue; /* PT_DYNAMIC */
                doff = is64 ? rd64(d, len, po + 8, le) : rd32(d, len, po + 4, le);
                dsz = is64 ? rd64(d, len, po + 32, le) : rd32(d, len, po + 16, le);
                for (ei = 0; ei * stride + stride <= dsz; ei++) {
                    size_t eo = (size_t)doff + (size_t)ei * stride;
                    int64_t tag;
                    if (!in_range(len, eo, stride)) break;
                    tag = is64 ? (int64_t)rd64(d, len, eo, le) : (int32_t)rd32(d, len, eo, le);
                    if (tag == 0) break;
                    if (tag == 5) { strtab_va = is64 ? rd64(d, len, eo + 8, le) : rd32(d, len, eo + 4, le); have_str = 1; }
                    else if (tag == 10) strsz = is64 ? rd64(d, len, eo + 8, le) : rd32(d, len, eo + 4, le);
                }
                if (have_str && binary_va_to_off(b, strtab_va, &soff) && soff < len) {
                    size_t slim = len - soff;
                    if (strsz && strsz < slim) slim = (size_t)strsz;
                    for (ei = 0; ei * stride + stride <= dsz; ei++) {
                        size_t eo = (size_t)doff + (size_t)ei * stride;
                        int64_t tag;
                        uint64_t val;
                        if (!in_range(len, eo, stride)) break;
                        tag = is64 ? (int64_t)rd64(d, len, eo, le) : (int32_t)rd32(d, len, eo, le);
                        if (tag == 0) break;
                        if (tag != 1) continue;
                        val = is64 ? rd64(d, len, eo + 8, le) : rd32(d, len, eo + 4, le);
                        if (val >= slim) continue;
                        libs_append(b, (const char *)d + soff + (size_t)val, slim - (size_t)val);
                    }
                }
                break; /* first PT_DYNAMIC wins */
            }
        }
    }
}

/* ---------------- PE ---------------- */
static void parse_pe_imports(BinaryFile *b, size_t opt, size_t optsize);
static void parse_pe_exports(BinaryFile *b, size_t opt, size_t optsize);
static void parse_pe_pdata(BinaryFile *b, size_t opt, size_t optsize);
static void parse_pe_debug(BinaryFile *b, size_t opt, size_t optsize);
static void parse_pe_tls(BinaryFile *b, size_t opt, size_t optsize);
static void parse_pe_cert(BinaryFile *b, size_t opt, size_t optsize);
static void parse_pe_guardcf(BinaryFile *b, size_t opt, size_t optsize);
static void parse_pe(BinaryFile *b) {
    const uint8_t *d = b->data; size_t len = b->len;
    bool le = true;
    size_t pe, coff, opt, sec_tab;
    uint16_t machine, nsec, optsize;
    uint32_t entry_rva = 0, i;
    uint64_t image_base = 0;

    pe = rd32(d, len, 0x3C, le);
    if (!in_range(len, pe, 24) || rd32(d, len, pe, le) != 0x4550u) {
        snprintf(b->load_error, sizeof b->load_error, "bad PE signature");
        return;
    }
    coff = pe + 4;
    machine = rd16(d, len, coff + 0, le);
    nsec = rd16(d, len, coff + 2, le);
    optsize = rd16(d, len, coff + 16, le);
    opt = coff + 20;
    if (machine == 0x8664) b->arch = ARCH_X86_64;
    else if (machine == 0xAA64) b->arch = ARCH_ARM64;
    else if (machine == 0x14C) b->arch = ARCH_X86;
    else if (machine == 0x1C0) b->arch = ARCH_ARM;
    if (optsize >= 2 && in_range(len, opt, optsize)) {
        uint16_t magic = rd16(d, len, opt, le);
        if (magic == 0x20B) {
            b->is64 = true; b->format = BIN_PE64;
            entry_rva = rd32(d, len, opt + 16, le);
            image_base = rd64(d, len, opt + 24, le);
        } else if (magic == 0x10B) {
            b->is64 = false; b->format = BIN_PE32;
            entry_rva = rd32(d, len, opt + 16, le);
            image_base = rd32(d, len, opt + 28, le);
        }
    }
    b->image_base = image_base;
    if (entry_rva) b->entry = image_base + entry_rva;
    sec_tab = opt + optsize;
    for (i = 0; i < nsec; i++) {
        size_t so = sec_tab + (size_t)i * 40;
        BinSection *s;
        uint32_t vsize, vaddr, rawsize, rawptr, chars;
        int k;
        if (!in_range(len, so, 40)) break;
        vsize = rd32(d, len, so + 8, le);
        vaddr = rd32(d, len, so + 12, le);
        rawsize = rd32(d, len, so + 16, le);
        rawptr = rd32(d, len, so + 20, le);
        chars = rd32(d, len, so + 36, le);
        s = add_section(b);
        if (!s) break;
        for (k = 0; k < 8; k++) {
            char c = (char)d[so + k];
            s->name[k] = (c >= 32 && c < 127) ? c : '\0';
            if (!c) break;
        }
        s->name[8] = '\0';
        s->vaddr = image_base + vaddr;
        s->file_off = rawptr;
        s->file_size = rawsize;
        s->mem_size = vsize ? vsize : rawsize;
        s->flags = 0;
        if (chars & 0x40000000u) s->flags |= BIN_SEC_READ;
        if (chars & 0x80000000u) s->flags |= BIN_SEC_WRITE;
        if (chars & 0x20000000u) s->flags |= BIN_SEC_EXEC;
        if (!s->flags) s->flags = BIN_SEC_READ;
        s->flags |= BIN_SEC_ALLOC; /* PE sections are all image-mapped */
    }
    parse_pe_imports(b, opt, optsize);
    parse_pe_exports(b, opt, optsize);
    parse_pe_pdata(b, opt, optsize);
    parse_pe_debug(b, opt, optsize);
    parse_pe_tls(b, opt, optsize);
    parse_pe_cert(b, opt, optsize);
    parse_pe_guardcf(b, opt, optsize);
}

/* PE import directory -> symbols at IAT slots ("DLL!Name", ordinal
   imports "DLL#n"). Every RVA translation and read is bounds-checked;
   hostile counts are capped. The symbol address is the IAT slot VA, so
   call [rip+IAT] targets resolve to names in goto/xrefs. */
static bool pe_rva_off(const BinaryFile *b, uint32_t rva, size_t *out) {
    return binary_va_to_off(b, b->image_base + (uint64_t)rva, out);
}
static void pe_copy_name(const BinaryFile *b, size_t off, char *dst, size_t cap) {
    size_t i = 0;
    if (cap == 0) return;
    while (i + 1 < cap && off + i < b->len) {
        uint8_t c = b->data[off + i];
        if (c == 0 || c < 32 || c >= 127) break;
        dst[i] = (char)c;
        i++;
    }
    dst[i] = '\0';
}
/* Walk one thunk array (ILT/INT) naming symbols at the matching IAT
   slots. Returns 0 only when add_symbol fails (caller must stop). */
static int pe_name_thunks(BinaryFile *b, const char *dll, uint32_t thunk_rva,
                          uint32_t iat_rva, int *total) {
    const uint8_t *d = b->data; size_t len = b->len; bool le = true;
    uint32_t ti, tsz = b->is64 ? 8 : 4;
    size_t t_off;
    if (!thunk_rva || !pe_rva_off(b, thunk_rva, &t_off)) return 1;
    for (ti = 0; ti < 4096 && *total < 65536; ti++) {
        size_t slot = t_off + (size_t)ti * tsz;
        uint64_t val;
        BinSymbol *s;
        if (!in_range(len, slot, tsz)) break;
        val = b->is64 ? rd64(d, len, slot, le) : rd32(d, len, slot, le);
        if (!val) break;
        s = add_symbol(b);
        if (!s) return 0;
        s->addr = b->image_base + (uint64_t)(iat_rva ? iat_rva : thunk_rva) + (uint64_t)ti * tsz;
        s->type = 2;
        s->defined = true;
        if (b->is64 ? (val & 0x8000000000000000ULL) != 0 : (val & 0x80000000u) != 0) {
            uint64_t ord = val & 0xFFFFu;
            if (dll[0]) snprintf(s->name, sizeof s->name, "%s#%llu", dll, (unsigned long long)ord);
            else snprintf(s->name, sizeof s->name, "#%llu", (unsigned long long)ord);
        } else {
            char fn[96];
            size_t hnoff;
            fn[0] = '\0';
            if (pe_rva_off(b, (uint32_t)val, &hnoff) && in_range(len, hnoff, 2))
                pe_copy_name(b, hnoff + 2, fn, sizeof fn);
            if (dll[0] && fn[0]) snprintf(s->name, sizeof s->name, "%s!%s", dll, fn);
            else if (fn[0]) snprintf(s->name, sizeof s->name, "%s", fn);
            else snprintf(s->name, sizeof s->name, "import_%llx", (unsigned long long)s->addr);
        }
        (*total)++;
    }
    return 1;
}

static void parse_pe_imports(BinaryFile *b, size_t opt, size_t optsize) {
    const uint8_t *d = b->data; size_t len = b->len; bool le = true;
    size_t dirbase = opt + (b->is64 ? 112 : 96);
    uint32_t nrva, di;
    int total = 0;
    nrva = rd32(d, len, opt + (b->is64 ? 108 : 92), le);
    if (nrva <= 1) return;
    /* regular imports (directory 1) */
    if (dirbase + 16 <= opt + optsize) {
        uint32_t imp_rva = rd32(d, len, dirbase + 8, le);
        size_t desc_off;
        if (imp_rva && pe_rva_off(b, imp_rva, &desc_off)) {
            for (di = 0; di < 256; di++) {
                size_t doff = desc_off + (size_t)di * 20;
                uint32_t oft, name_rva, ft, thunk_rva;
                char dll[64];
                if (!in_range(len, doff, 20)) break;
                oft = rd32(d, len, doff + 0, le);
                name_rva = rd32(d, len, doff + 12, le);
                ft = rd32(d, len, doff + 16, le);
                if (!oft && !name_rva && !ft) break; /* null descriptor */
                dll[0] = '\0';
                if (name_rva) {
                    size_t noff;
                    if (pe_rva_off(b, name_rva, &noff)) pe_copy_name(b, noff, dll, sizeof dll);
                }
                thunk_rva = oft ? oft : ft;
                if (!pe_name_thunks(b, dll, thunk_rva, ft, &total)) return;
            }
        }
    }
    /* delay-load imports (directory 13): 32-byte descriptors; grAttrs
       bit0 selects VA-form fields instead of RVAs. */
    if (nrva > 13 && dirbase + 112 <= opt + optsize) {
        uint32_t dly_rva = rd32(d, len, dirbase + 13 * 8, le);
        size_t desc_off;
        if (dly_rva && pe_rva_off(b, dly_rva, &desc_off)) {
            for (di = 0; di < 256; di++) {
                size_t doff = desc_off + (size_t)di * 32;
                uint32_t attrs, name_rva, iat_rva, int_rva;
                char dll[64];
                if (!in_range(len, doff, 32)) break;
                attrs = rd32(d, len, doff + 0, le);
                name_rva = rd32(d, len, doff + 4, le);
                iat_rva = rd32(d, len, doff + 12, le);
                int_rva = rd32(d, len, doff + 16, le);
                if (!attrs && !name_rva && !iat_rva && !int_rva) break; /* null descriptor */
                if (attrs & 1u) { /* VA form: strip image base (mod 2^32) */
                    uint32_t lb = (uint32_t)b->image_base;
                    if (name_rva) name_rva -= lb;
                    if (iat_rva) iat_rva -= lb;
                    if (int_rva) int_rva -= lb;
                }
                dll[0] = '\0';
                if (name_rva) {
                    size_t noff;
                    if (pe_rva_off(b, name_rva, &noff)) pe_copy_name(b, noff, dll, sizeof dll);
                }
                if (!pe_name_thunks(b, dll, int_rva ? int_rva : iat_rva, iat_rva, &total)) return;
            }
        }
    }
}

/* PE export directory (directory 0) -> defined symbols at their export
   RVAs. Named exports take their table name; ordinal-only exports get
   "ordinal_<n>". Function RVAs inside the export directory range are
   forwarders (string naming another DLL's export) — named ones still
   surface at that RVA with the target appended in parentheses,
   unnamed ones are skipped. */
static void parse_pe_exports(BinaryFile *b, size_t opt, size_t optsize) {
    const uint8_t *d = b->data; size_t len = b->len; bool le = true;
    size_t dirbase = opt + (b->is64 ? 112 : 96);
    uint32_t exp_rva, exp_size, base_ord, nfuncs, nnames;
    uint32_t addr_funcs, addr_names, addr_ords, i;
    size_t edo, funcs_off, names_off = 0, ords_off = 0;
    uint8_t *named;
    if (dirbase + 8 > opt + optsize) return;
    exp_rva = rd32(d, len, dirbase + 0, le);
    exp_size = rd32(d, len, dirbase + 4, le);
    if (!exp_rva || !pe_rva_off(b, exp_rva, &edo) || !in_range(len, edo, 40)) return;
    base_ord = rd32(d, len, edo + 16, le);
    nfuncs = rd32(d, len, edo + 20, le);
    nnames = rd32(d, len, edo + 24, le);
    addr_funcs = rd32(d, len, edo + 28, le);
    addr_names = rd32(d, len, edo + 32, le);
    addr_ords = rd32(d, len, edo + 36, le);
    if (!nfuncs || nfuncs > 65536) return;
    if (nnames > nfuncs) nnames = nfuncs;
    if (!addr_funcs || !pe_rva_off(b, addr_funcs, &funcs_off)) return;
    named = (uint8_t *)calloc(nfuncs, 1);
    if (!named) return;
    if (nnames && addr_names && addr_ords &&
        pe_rva_off(b, addr_names, &names_off) && pe_rva_off(b, addr_ords, &ords_off)) {
        for (i = 0; i < nnames; i++) {
            size_t nslot = names_off + (size_t)i * 4;
            size_t oo = ords_off + (size_t)i * 2;
            uint32_t name_rva, idx, frva;
            size_t soff;
            char nm[96];
            BinSymbol *s;
            const BinSection *vs;
            if (!in_range(len, nslot, 4) || !in_range(len, oo, 2)) break;
            name_rva = rd32(d, len, nslot, le);
            idx = rd16(d, len, oo, le);
            if (idx >= nfuncs) continue;
            if (!in_range(len, funcs_off + (size_t)idx * 4, 4)) continue;
            frva = rd32(d, len, funcs_off + (size_t)idx * 4, le);
            if (!frva) continue;
            nm[0] = '\0';
            if (name_rva && pe_rva_off(b, name_rva, &soff)) pe_copy_name(b, soff, nm, sizeof nm);
            if (!nm[0]) continue;
            s = add_symbol(b);
            if (!s) { free(named); return; }
            if (exp_size && frva >= exp_rva && frva - exp_rva < exp_size &&
                pe_rva_off(b, frva, &soff)) {
                /* forwarder: string names the target DLL's export */
                char fw[64];
                fw[0] = '\0';
                pe_copy_name(b, soff, fw, sizeof fw);
                if (fw[0]) snprintf(s->name, sizeof s->name, "%s (%s)", nm, fw);
                else snprintf(s->name, sizeof s->name, "%s", nm);
            } else {
                snprintf(s->name, sizeof s->name, "%s", nm);
            }
            s->addr = b->image_base + frva;
            s->size = 0;
            s->defined = true;
            vs = binary_section_at_va(b, s->addr);
            s->type = (vs && (vs->flags & BIN_SEC_EXEC)) ? 2 : 1;
            named[idx] = 1;
        }
    }
    for (i = 0; i < nfuncs; i++) {
        uint32_t frva;
        BinSymbol *s;
        const BinSection *vs;
        if (named[i]) continue;
        if (!in_range(len, funcs_off + (size_t)i * 4, 4)) break;
        frva = rd32(d, len, funcs_off + (size_t)i * 4, le);
        if (!frva) continue;
        if (exp_size && frva >= exp_rva && frva - exp_rva < exp_size) continue; /* unnamed forwarder */
        s = add_symbol(b);
        if (!s) break;
        snprintf(s->name, sizeof s->name, "ordinal_%u", base_ord + i);
        s->addr = b->image_base + frva;
        s->size = 0;
        s->defined = true;
        vs = binary_section_at_va(b, s->addr);
        s->type = (vs && (vs->flags & BIN_SEC_EXEC)) ? 2 : 1;
    }
    free(named);
}

/* PE exception directory (directory 3): RUNTIME_FUNCTION entries
   {BeginAddress, EndAddress, UnwindData} (RVAs, 12 bytes) give exact
   function extents. Kept as VA pairs for analysis seeding/sizing. */
static void parse_pe_pdata(BinaryFile *b, size_t opt, size_t optsize) {
    const uint8_t *d = b->data; size_t len = b->len; bool le = true;
    size_t dirbase = opt + (b->is64 ? 112 : 96);
    uint32_t nrva, rva, size, count, i, n = 0;
    size_t off;
    uint64_t *arr;
    nrva = rd32(d, len, opt + (b->is64 ? 108 : 92), le);
    if (nrva <= 3 || dirbase + 32 > opt + optsize) return;
    rva = rd32(d, len, dirbase + 24, le);
    size = rd32(d, len, dirbase + 28, le);
    if (!rva || size < 12) return;
    if (!pe_rva_off(b, rva, &off)) return;
    count = size / 12;
    if (count > 100000) count = 100000;
    arr = (uint64_t *)malloc((size_t)count * 2 * sizeof(uint64_t));
    if (!arr) return;
    for (i = 0; i < count; i++) {
        size_t eo = off + (size_t)i * 12;
        uint32_t begin, end;
        if (!in_range(len, eo, 12)) break;
        begin = rd32(d, len, eo + 0, le);
        end = rd32(d, len, eo + 4, le);
        if (!begin || end <= begin) continue;
        arr[n * 2 + 0] = b->image_base + begin;
        arr[n * 2 + 1] = b->image_base + end;
        n++;
    }
    if (!n) { free(arr); return; }
    b->pdata = arr;
    b->npdata = (int)n * 2;
}

/* PE debug directory (directory 6): IMAGE_DEBUG_DIRECTORY entries
   (28 bytes); type 2 (CODEVIEW) carries an RSDS/NB10 record whose tail
   is the PDB path. Only the path is kept. */
static void parse_pe_debug(BinaryFile *b, size_t opt, size_t optsize) {
    const uint8_t *d = b->data; size_t len = b->len; bool le = true;
    size_t dirbase = opt + (b->is64 ? 112 : 96);
    uint32_t nrva, rva, size, count, i;
    size_t off;
    nrva = rd32(d, len, opt + (b->is64 ? 108 : 92), le);
    if (nrva <= 6 || dirbase + 56 > opt + optsize) return;
    rva = rd32(d, len, dirbase + 48, le);
    size = rd32(d, len, dirbase + 52, le);
    if (!rva || size < 28) return;
    if (!pe_rva_off(b, rva, &off)) return;
    count = size / 28;
    if (count > 64) count = 64;
    for (i = 0; i < count; i++) {
        size_t eo = off + (size_t)i * 28;
        uint32_t type, raw_size, raw_ptr;
        size_t poff, limit, q;
        if (!in_range(len, eo, 28)) break;
        type = rd32(d, len, eo + 12, le);
        if (type != 2) continue;
        raw_size = rd32(d, len, eo + 16, le);
        raw_ptr = rd32(d, len, eo + 24, le); /* PointerToRawData (file offset); +20 is AddressOfRawData (RVA) */
        if (!raw_ptr || raw_size < 12 || !in_range(len, raw_ptr, 12)) continue;
        poff = (size_t)raw_ptr;
        limit = poff + raw_size;
        if (limit > len) limit = len;
        if (!memcmp(d + poff, "RSDS", 4)) poff += 24;
        else if (!memcmp(d + poff + 4, "NB10", 4)) poff += 12;
        else continue;
        if (poff >= limit) continue;
        q = 0;
        while (poff + q < limit && q + 1 < sizeof b->pdb_path) {
            uint8_t c = d[poff + q];
            if (!c || c < 32 || c >= 127) break;
            b->pdb_path[q++] = (char)c;
        }
        b->pdb_path[q] = '\0';
        if (b->pdb_path[0]) return;
    }
}

/* PE load-config Guard CF table (directory 10): VA array of
   functions valid as indirect-call targets, seeded into fstarts
   like other linker-recorded starts. Offsets per winnt.h: x64
   table@+128/count@+136 (qwords, need 144); x86 table@+80/count@+84
   (dwords, need 88). */
static void parse_pe_guardcf(BinaryFile *b, size_t opt, size_t optsize) {
    const uint8_t *d = b->data; size_t len = b->len; bool le = true;
    size_t dirbase = opt + (b->is64 ? 112 : 96);
    uint32_t nrva, rva, size;
    size_t off, toff, esz, need;
    uint64_t table_va, count, k;
    uint64_t *arr = NULL;
    int n = 0, cap = 0;
    nrva = rd32(d, len, opt + (b->is64 ? 108 : 92), le);
    if (nrva <= 10 || dirbase + 88 > opt + optsize) return;
    esz = b->is64 ? 8 : 4;
    need = b->is64 ? 144 : 88;
    rva = rd32(d, len, dirbase + 80, le);
    size = rd32(d, len, dirbase + 84, le);
    if (!rva || size < need) return;
    if (!pe_rva_off(b, rva, &off) || !in_range(len, off, need)) return;
    if (rd32(d, len, off, le) < need) return; /* struct Size self-check */
    if (b->is64) {
        table_va = rd64(d, len, off + 128, le);
        count = rd64(d, len, off + 136, le);
    } else {
        table_va = rd32(d, len, off + 80, le);
        count = rd32(d, len, off + 84, le);
    }
    if (!table_va || !count || count > 262144) return;
    if (!binary_va_to_off(b, table_va, &toff)) return;
    for (k = 0; k < count; k++) {
        size_t eo = toff + (size_t)k * esz;
        uint64_t va;
        if (!in_range(len, eo, esz)) break;
        va = b->is64 ? rd64(d, len, eo, le) : rd32(d, len, eo, le);
        if (!va || !binary_section_at_va(b, va)) continue;
        if (n >= cap) {
            int nc = cap ? cap * 2 : 1024;
            uint64_t *na = (uint64_t *)realloc(arr, (size_t)nc * sizeof(uint64_t));
            if (!na) break;
            arr = na; cap = nc;
        }
        arr[n++] = va;
    }
    if (n) {
        uint64_t *na = (uint64_t *)realloc(b->fstarts, (size_t)(b->nfstarts + n) * sizeof(uint64_t));
        if (na) {
            memcpy(na + b->nfstarts, arr, (size_t)n * sizeof(uint64_t));
            b->fstarts = na;
            b->nfstarts += n;
        }
    }
    free(arr);
}

/* PE attribute certificate table (directory 4): uniquely among the
   directories its first field is a FILE OFFSET, pointing at
   WIN_CERTIFICATE records. Recorded in the same codesig fields as
   Mach-O LC_CODE_SIGNATURE when the first header validates. */
static void parse_pe_cert(BinaryFile *b, size_t opt, size_t optsize) {
    const uint8_t *d = b->data; size_t len = b->len; bool le = true;
    size_t dirbase = opt + (b->is64 ? 112 : 96);
    uint32_t nrva, off, size, dwlen;
    nrva = rd32(d, len, opt + (b->is64 ? 108 : 92), le);
    if (nrva <= 4 || dirbase + 40 > opt + optsize) return;
    off = rd32(d, len, dirbase + 32, le);
    size = rd32(d, len, dirbase + 36, le);
    if (!off || size < 8 || !in_range(len, off, 8)) return;
    dwlen = rd32(d, len, off, le);
    if (dwlen < 8 || dwlen > size) return;
    b->codesig_off = off;
    b->codesig_size = size;
}

/* PE TLS directory (directory 9): the callback array (VAs of functions
   the loader invokes before the entry point) becomes tls_callback_N
   symbols by array slot. */
static void parse_pe_tls(BinaryFile *b, size_t opt, size_t optsize) {
    const uint8_t *d = b->data; size_t len = b->len; bool le = true;
    size_t dirbase = opt + (b->is64 ? 112 : 96);
    uint32_t nrva, rva, i, ptrsz = b->is64 ? 8 : 4;
    uint64_t cb_va;
    size_t off, coff;
    nrva = rd32(d, len, opt + (b->is64 ? 108 : 92), le);
    if (nrva <= 9 || dirbase + 80 > opt + optsize) return;
    rva = rd32(d, len, dirbase + 72, le);
    if (!rva) return;
    if (!pe_rva_off(b, rva, &off)) return;
    if (b->is64) {
        if (!in_range(len, off, 40)) return;
        cb_va = rd64(d, len, off + 24, le);
    } else {
        if (!in_range(len, off, 24)) return;
        cb_va = rd32(d, len, off + 12, le);
    }
    if (!cb_va || !binary_va_to_off(b, cb_va, &coff)) return;
    for (i = 0; i < 256; i++) {
        size_t eo = coff + (size_t)i * ptrsz;
        uint64_t va;
        BinSymbol *s;
        const BinSection *vs;
        if (!in_range(len, eo, ptrsz)) break;
        va = b->is64 ? rd64(d, len, eo, le) : rd32(d, len, eo, le);
        if (!va) break;
        vs = binary_section_at_va(b, va);
        if (!vs) continue;
        s = add_symbol(b);
        if (!s) return;
        snprintf(s->name, sizeof s->name, "tls_callback_%u", i);
        s->addr = va;
        s->size = 0;
        s->defined = true;
        s->type = (vs->flags & BIN_SEC_EXEC) ? 2 : 1;
    }
}

/* COFF object (.obj): header at 0, no optional header semantics, no image base */
static void parse_coff(BinaryFile *b) {
    const uint8_t *d = b->data; size_t len = b->len;
    bool le = true;
    uint16_t machine = rd16(d, len, 0, le), nsec = rd16(d, len, 2, le);
    uint16_t optsize = rd16(d, len, 16, le);
    uint32_t i;
    size_t sec_tab = 20 + (size_t)optsize;
    b->format = BIN_COFF;
    b->is64 = (machine == 0x8664 || machine == 0xAA64);
    if (machine == 0x8664) b->arch = ARCH_X86_64;
    else if (machine == 0xAA64) b->arch = ARCH_ARM64;
    else if (machine == 0x14C) b->arch = ARCH_X86;
    else if (machine == 0x1C0) b->arch = ARCH_ARM;
    for (i = 0; i < nsec; i++) {
        size_t so = sec_tab + (size_t)i * 40;
        BinSection *s;
        uint32_t vsize, vaddr, rawsize, rawptr, chars;
        int k;
        if (!in_range(len, so, 40)) break;
        vsize = rd32(d, len, so + 8, le);
        vaddr = rd32(d, len, so + 12, le);
        rawsize = rd32(d, len, so + 16, le);
        rawptr = rd32(d, len, so + 20, le);
        chars = rd32(d, len, so + 36, le);
        s = add_section(b);
        if (!s) break;
        for (k = 0; k < 8; k++) {
            char c = (char)d[so + k];
            s->name[k] = (c >= 32 && c < 127) ? c : '\0';
            if (!c) break;
        }
        s->name[8] = '\0';
        s->vaddr = vaddr;
        s->file_off = rawptr;
        s->file_size = rawsize;
        s->mem_size = vsize ? vsize : rawsize;
        s->flags = 0;
        if (chars & 0x40000000u) s->flags |= BIN_SEC_READ;
        if (chars & 0x80000000u) s->flags |= BIN_SEC_WRITE;
        if (chars & 0x20000000u) s->flags |= BIN_SEC_EXEC;
        if (!s->flags) s->flags = BIN_SEC_READ;
        s->flags |= BIN_SEC_ALLOC;
    }
}

/* ---------------- Mach-O ---------------- */
static BinArch macho_arch(uint32_t cputype) {
    switch (cputype) {
    case 0x01000007u: return ARCH_X86_64;
    case 0x0100000Cu: return ARCH_ARM64;
    case 7: return ARCH_X86;
    case 12: return ARCH_ARM;
    default: return ARCH_UNKNOWN;
    }
}
typedef struct { char name[16]; uint64_t addr, size; uint32_t flags, res1, res2; } StubSec;

/* Name __stubs stubs and lazy/non-lazy symbol-pointer slots via the
   LC_DYSYMTAB indirect symbol table (classic pre-chained-fixups Mach-O).
   reserved1 = first indirect index; __stubs step = reserved2, pointer
   sections step = pointer size. Each symbol named once (first slot). */
static void parse_macho_stub_names(BinaryFile *b, size_t ind_off, uint32_t ind_count,
                                   size_t symoff, uint32_t nsyms, size_t stroff, uint32_t strsize,
                                   bool is64, const StubSec *secs, int nsecs) {
    const uint8_t *d = b->data; size_t len = b->len; bool le = b->little_endian;
    size_t syment = is64 ? 16 : 12;
    uint8_t *bound;
    int si;
    if (!ind_count || ind_count > 1000000 || !nsyms) return;
    bound = (uint8_t *)calloc(nsyms, 1);
    if (!bound) return;
    for (si = 0; si < nsecs; si++) {
        const StubSec *s = &secs[si];
        uint32_t step;
        uint64_t count, i;
        if (!strcmp(s->name, "__stubs")) {
            step = s->res2;
            if (!step) continue; /* cannot derive stub count */
        } else {
            step = is64 ? 8 : 4;
        }
        count = s->size / step;
        for (i = 0; i < count; i++) {
            uint64_t ii = (uint64_t)s->res1 + i;
            size_t io, seo, name_idx, noff;
            uint32_t symidx;
            BinSymbol *sym;
            char fname[96];
            if (ii >= ind_count) break;
            io = ind_off + (size_t)ii * 4;
            if (!in_range(len, io, 4)) break;
            symidx = rd32(d, len, io, le);
            if (symidx == 0 || symidx >= nsyms || bound[symidx]) continue;
            seo = symoff + (size_t)symidx * syment;
            if (!in_range(len, seo, 4)) continue;
            name_idx = rd32(d, len, seo, le);
            if (name_idx == 0 || name_idx >= strsize) continue;
            noff = stroff + (size_t)name_idx;
            fname[0] = '\0';
            {
                size_t q = 0, limit = stroff + strsize;
                if (limit > len) limit = len;
                while (q + 1 < sizeof fname && noff + q < limit) {
                    uint8_t c = d[noff + q];
                    if (!c || c < 32 || c >= 127) break;
                    fname[q++] = (char)c;
                }
                fname[q] = '\0';
            }
            if (!fname[0]) continue;
            sym = add_symbol(b);
            if (!sym) { free(bound); return; }
            snprintf(sym->name, sizeof sym->name, "%s", fname);
            sym->addr = s->addr + i * step;
            sym->size = 0;
            sym->defined = true;
            {
                const BinSection *vs = binary_section_at_va(b, sym->addr);
                sym->type = (vs && (vs->flags & BIN_SEC_EXEC)) ? 2 : 1;
            }
            bound[symidx] = 1;
        }
    }
    free(bound);
}
/* Walk LC_DYLD_CHAINED_FIXUPS chains and name each bound slot after its
   import (skips formats other than PTR_64/PTR_64_OFFSET and the ARM64E
   userland families). segment_offset is relative to the __TEXT vmaddr.
   All offsets/counts bounds-checked; each import named once (first slot). */
/* Classic dyld bind opcodes (LC_DYLD_INFO bind/weak_bind/lazy_bind
   streams): each BIND_TYPE_POINTER do-bind names its pointer slot with
   the bound symbol; slots already named (symtab/indirect passes) are
   kept once. Lazy streams carry multiple DONE-terminated groups, so
   DONE there resets state and continues. Unknown opcodes (incl.
   THREAD) stop the stream rather than risk misread names. */
static bool macho_rd_uleb(const uint8_t *d, size_t end, size_t *pos, uint64_t *out) {
    uint64_t v = 0;
    int shift = 0;
    while (*pos < end && shift < 64) {
        uint8_t c = d[(*pos)++];
        v |= (uint64_t)(c & 0x7Fu) << shift;
        if (!(c & 0x80u)) { *out = v; return true; }
        shift += 7;
    }
    return false;
}
static bool macho_rd_sleb(const uint8_t *d, size_t end, size_t *pos) {
    int shift = 0;
    uint8_t c;
    do {
        if (shift >= 70 || *pos >= end) return false;
        c = d[(*pos)++];
        shift += 7;
    } while (c & 0x80u);
    return true;
}
static void macho_bind_emit(BinaryFile *b, const char *name, uint64_t va) {
    int k;
    BinSymbol *sym;
    const BinSection *vs;
    for (k = 0; k < b->nsym; k++)
        if (b->syms[k].addr == va && !strcmp(b->syms[k].name, name)) return;
    sym = add_symbol(b);
    if (!sym) return;
    snprintf(sym->name, sizeof sym->name, "%s", name);
    sym->addr = va;
    sym->size = 0;
    sym->defined = true;
    vs = binary_section_at_va(b, va);
    sym->type = (vs && (vs->flags & BIN_SEC_EXEC)) ? 2 : 1;
}
static void macho_bind_stream(BinaryFile *b, size_t off, uint32_t size, bool is_lazy,
                              const uint64_t *seg_vmaddr, int nseg, uint64_t ptrsz) {
    const uint8_t *d = b->data; size_t len = b->len;
    size_t pos = off, end = off + size;
    int seg_index = -1, binds = 0, have_name = 0;
    uint64_t seg_offset = 0;
    uint32_t type = 1;
    char name[96];
    name[0] = '\0';
    if (off > len) return;
    if (end > len) end = len;
    while (pos < end && binds < 16384) {
        uint8_t byte = d[pos++];
        uint8_t op = (uint8_t)(byte & 0xF0u);
        uint8_t imm = (uint8_t)(byte & 0x0Fu);
        if (op == 0x00u) {                    /* DONE */
            if (!is_lazy) return;
            seg_index = -1; seg_offset = 0; type = 1; have_name = 0;
        } else if (op == 0x10u || op == 0x30u) { /* ordinal imm/special: ignore */
        } else if (op == 0x20u) {             /* ordinal uleb: ignore */
            uint64_t v;
            if (!macho_rd_uleb(d, end, &pos, &v)) return;
        } else if (op == 0x40u) {             /* SET_SYMBOL_TRAILING_FLAGS_IMM */
            size_t q = pos, nl = 0;
            int bad = 0;
            while (q < end && d[q]) {
                uint8_t c = d[q];
                if (c < 32 || c >= 127) bad = 1;
                if (nl + 1 < sizeof name) name[nl++] = (char)c;
                q++;
            }
            if (q >= end) return;             /* unterminated: stop */
            name[nl] = '\0';
            pos = q + 1;
            have_name = !bad && nl > 0;
        } else if (op == 0x50u) {             /* SET_TYPE_IMM */
            type = imm;
        } else if (op == 0x60u) {             /* SET_ADDEND_SLEB */
            if (!macho_rd_sleb(d, end, &pos)) return;
        } else if (op == 0x70u) {             /* SET_SEGMENT_AND_OFFSET_ULEB */
            uint64_t v;
            seg_index = imm;
            if (!macho_rd_uleb(d, end, &pos, &v)) return;
            seg_offset = v;
        } else if (op == 0x80u) {             /* ADD_ADDR_ULEB */
            uint64_t v;
            if (!macho_rd_uleb(d, end, &pos, &v)) return;
            seg_offset += v;
        } else if (op == 0x90u) {             /* DO_BIND */
            if (type == 1 && have_name && seg_index >= 0 && seg_index < nseg)
                macho_bind_emit(b, name, seg_vmaddr[seg_index] + seg_offset);
            binds++;
        } else if (op == 0xA0u) {             /* DO_BIND_ADD_ADDR_ULEB */
            uint64_t v;
            if (type == 1 && have_name && seg_index >= 0 && seg_index < nseg)
                macho_bind_emit(b, name, seg_vmaddr[seg_index] + seg_offset);
            binds++;
            if (!macho_rd_uleb(d, end, &pos, &v)) return;
            seg_offset += v + ptrsz;
        } else if (op == 0xB0u) {             /* DO_BIND_ADD_ADDR_IMM_SCALED */
            if (type == 1 && have_name && seg_index >= 0 && seg_index < nseg)
                macho_bind_emit(b, name, seg_vmaddr[seg_index] + seg_offset);
            binds++;
            seg_offset += (uint64_t)imm * ptrsz + ptrsz;
        } else if (op == 0xC0u) {             /* DO_BIND_ULEB_TIMES_SKIPPING_ULEB */
            uint64_t cnt, skip;
            if (!macho_rd_uleb(d, end, &pos, &cnt) ||
                !macho_rd_uleb(d, end, &pos, &skip)) return;
            while (cnt-- && binds < 16384) {
                if (type == 1 && have_name && seg_index >= 0 && seg_index < nseg)
                    macho_bind_emit(b, name, seg_vmaddr[seg_index] + seg_offset);
                binds++;
                seg_offset += skip + ptrsz;
            }
        } else {
            return;                           /* THREAD/reserved: stop */
        }
    }
}
static void parse_macho_chain_imports(BinaryFile *b, size_t fixoff, uint32_t fixsize,
                                      uint64_t text_vmaddr,
                                      const uint64_t *seg_vmaddr, const uint64_t *seg_fileoff,
                                      int nseg) {
    const uint8_t *d = b->data; size_t len = b->len; bool le = b->little_endian;
    uint32_t starts_off, imports_off, symbols_off, imports_count, imports_fmt, symbols_fmt;
    uint32_t seg_count, si;
    size_t starts, fixend;
    uint8_t *bound;
    if (!in_range(len, fixoff, 28) || fixsize < 28) return;
    fixend = fixoff + fixsize;
    if (fixend > len) fixend = len;
    starts_off = rd32(d, len, fixoff + 4, le);
    imports_off = rd32(d, len, fixoff + 8, le);
    symbols_off = rd32(d, len, fixoff + 12, le);
    imports_count = rd32(d, len, fixoff + 16, le);
    imports_fmt = rd32(d, len, fixoff + 20, le);
    symbols_fmt = rd32(d, len, fixoff + 24, le);
    if ((imports_fmt < 1 || imports_fmt > 3) || symbols_fmt != 0) return; /* raw pool only (not zlib) */
    /* entry sizes: fmt1 4B (name in low u32), fmt2 8B (+i32 addend),
       fmt3 16B (name in high 32 bits of first u64, then u64 addend) */
    uint32_t iesz = imports_fmt == 1 ? 4 : imports_fmt == 2 ? 8 : 16;
    if (imports_count == 0 || imports_count > 65536) return;
    bound = (uint8_t *)calloc(imports_count, 1);
    if (!bound) return;
    starts = fixoff + starts_off;
    if (in_range(len, starts, 4)) {
        seg_count = rd32(d, len, starts, le);
        if (seg_count > (uint32_t)nseg) seg_count = (uint32_t)nseg;
        for (si = 0; si < seg_count; si++) {
            uint32_t rel, page_count, p;
            size_t sb;
            uint16_t page_size, fmt;
            uint64_t seg_off, seg_base_va, seg_base_fo;
            int kind; /* 0: PTR_64 bind63/ord24/next12x4; 1: ARM64E bind62/ord16/next11x8; 2: USERLAND24 ord24; 3: PTR_32 bind31/ord20/next5x4 (4-byte entries) */
            if (!in_range(len, starts + 4 + (size_t)si * 4, 4)) break;
            rel = rd32(d, len, starts + 4 + (size_t)si * 4, le);
            if (!rel) continue;
            sb = starts + rel;
            if (!in_range(len, sb, 22)) continue;
            page_size = rd16(d, len, sb + 4, le);
            fmt = rd16(d, len, sb + 6, le);
            seg_off = rd64(d, len, sb + 8, le);
            page_count = rd16(d, len, sb + 20, le);
            if (fmt == 6 || fmt == 2) kind = 0;
            else if (fmt == 1 || fmt == 9) kind = 1;
            else if (fmt == 12) kind = 2;
            else if (fmt == 3) kind = 3;
            else continue;
            if (!page_size || page_count > 100000) continue;
            if (seg_vmaddr[si] < text_vmaddr) continue;
            if (seg_off < seg_vmaddr[si] - text_vmaddr) continue;
            seg_base_va = text_vmaddr + seg_off;
            seg_base_fo = seg_fileoff[si] + (seg_off - (seg_vmaddr[si] - text_vmaddr));
            for (p = 0; p < page_count; p++) {
                size_t pso = sb + 22 + (size_t)p * 2;
                uint16_t ps, multi[64];
                int nmulti = 0, mi;
                if (!in_range(len, pso, 2)) break;
                ps = rd16(d, len, pso, le);
                if (ps == 0xFFFFu) continue; /* START_NONE */
                if (ps & 0x8000u) { /* START_MULTI: chain_starts[] follows page_start[] */
                    size_t cs = sb + 22 + (size_t)page_count * 2;
                    while (nmulti < 64) {
                        uint16_t v;
                        if (!in_range(len, cs, 2)) break;
                        v = rd16(d, len, cs, le); cs += 2;
                        multi[nmulti++] = (uint16_t)(v & 0x7FFFu);
                        if (v & 0x8000u) break; /* START_LAST */
                    }
                } else {
                    multi[0] = ps; nmulti = 1;
                }
                for (mi = 0; mi < nmulti; mi++) {
                    uint64_t va = seg_base_va + (uint64_t)p * page_size + multi[mi];
                    uint64_t fo = seg_base_fo + (uint64_t)p * page_size + multi[mi];
                    uint64_t page_end = seg_base_va + ((uint64_t)p + 1) * page_size;
                    int guard = 0;
                    while (guard++ < 100000) {
                        uint64_t ptr;
                        int isbind;
                        uint32_t ordinal = 0, nextv = 0;
                        if (kind == 3) {
                            /* PTR_32 entries are 4 bytes; non-pointer data may
                               be co-opted into the chain, so never step out
                               of the chain's page. */
                            if (va >= page_end) break;
                            if (fo > (uint64_t)len || (uint64_t)len - fo < 4) break;
                            ptr = rd32(d, len, (size_t)fo, le);
                            isbind = (ptr >> 31) != 0;
                            ordinal = (uint32_t)(ptr & 0xFFFFFu);
                            nextv = (uint32_t)((ptr >> 26) & 0x1Fu);
                        } else {
                            if (fo > (uint64_t)len || (uint64_t)len - fo < 8) break;
                            ptr = rd64(d, len, (size_t)fo, le);
                            if (kind == 0) {
                                isbind = (ptr >> 63) != 0;
                                ordinal = (uint32_t)(ptr & 0xFFFFFFu);
                                nextv = (uint32_t)((ptr >> 51) & 0xFFFu);
                            } else {
                                isbind = ((ptr >> 62) & 1u) != 0;
                                ordinal = (uint32_t)(kind == 2 ? (ptr & 0xFFFFFFu) : (ptr & 0xFFFFu));
                                nextv = (uint32_t)((ptr >> 51) & 0x7FFu);
                            }
                        }
                        if (isbind && ordinal < imports_count && !bound[ordinal]) {
                            size_t io = fixoff + imports_off + (size_t)ordinal * iesz;
                            size_t need = imports_fmt == 3 ? 8 : 4;
                            if (in_range(len, io, need)) {
                                uint32_t name_off = imports_fmt == 3
                                    ? (uint32_t)(rd64(d, len, io, le) >> 32)
                                    : rd32(d, len, io, le) >> 9;
                                size_t noff = fixoff + symbols_off + name_off;
                                if (noff < fixend) {
                                    BinSymbol *sym = add_symbol(b);
                                    if (!sym) { free(bound); return; }
                                    {
                                        size_t q = 0;
                                        while (q + 1 < sizeof sym->name && noff + q < fixend) {
                                            uint8_t c = d[noff + q];
                                            if (!c || c < 32 || c >= 127) break;
                                            sym->name[q++] = (char)c;
                                        }
                                        sym->name[q] = '\0';
                                    }
                                    sym->addr = va;
                                    sym->size = 0;
                                    sym->defined = true;
                                    {
                                        const BinSection *vs = binary_section_at_va(b, va);
                                        sym->type = (vs && (vs->flags & BIN_SEC_EXEC)) ? 2 : 1;
                                    }
                                    bound[ordinal] = 1;
                                }
                            }
                        }
                        if (!nextv) break;
                        {
                            uint64_t step = (uint64_t)nextv * (uint64_t)(kind == 1 || kind == 2 ? 8 : 4);
                            fo += step;
                            va += step;
                        }
                    }
                }
            }
        }
    }
    free(bound);
}

/* Mach-O export trie (LC_DYLD_EXPORTS_TRIE / LC_DYLD_INFO export range):
   a node is uleb terminalSize + terminal payload + u8 childCount, then
   per child a cstr label and an absolute (from trie start) uleb node
   offset. The symbol name is the label path from the root. Regular
   terminals carry flags + address offset from the image base (an
   absolute vmaddr when flag 0x2, EXPORT_SYMBOL_FLAGS_ABSOLUTE, is set);
   stub-and-resolver terminals name their stub; reexports carry no local
   address and are skipped. */
static bool trie_uleb(const uint8_t *t, size_t tsize, size_t *pos, uint64_t *out) {
    uint64_t v = 0;
    int shift = 0;
    while (shift < 64) {
        uint8_t c;
        if (*pos >= tsize) return false;
        c = t[(*pos)++];
        v |= (uint64_t)(c & 0x7Fu) << shift;
        shift += 7;
        if (!(c & 0x80u)) { *out = v; return true; }
    }
    return false;
}

static void trie_walk(BinaryFile *b, const uint8_t *t, size_t tsize, size_t node,
                      char *prefix, size_t plen, int depth, int *budget, uint64_t text_base) {
    size_t pos = node;
    uint64_t termsz = 0;
    if (plen >= 96) return;
    if (depth > 128 || *budget <= 0) return;
    (*budget)--;
    if (!trie_uleb(t, tsize, &pos, &termsz)) return;
    if (termsz > (uint64_t)(tsize - pos)) return;
    if (termsz && plen) {
        size_t tp = pos;
        uint64_t flags = 0, addr = 0;
        bool have = false;
        if (trie_uleb(t, tsize, &tp, &flags)) {
            if (flags & 0x8u) {
                /* reexport: no local address to name */
            } else {
                have = trie_uleb(t, tsize, &tp, &addr); /* addr offset, or stub offset when flag 0x10 */
                if (tp > pos + (size_t)termsz) have = false;
            }
            if (have) {
                uint64_t saddr = (flags & 0x2u) ? addr : text_base + addr;
                int i, dup = 0;
                BinSymbol *s;
                const BinSection *vs;
                for (i = 0; i < b->nsym; i++)
                    if (b->syms[i].addr == saddr && b->syms[i].defined &&
                        strlen(b->syms[i].name) == plen &&
                        !memcmp(b->syms[i].name, prefix, plen)) { dup = 1; break; }
                if (!dup && (s = add_symbol(b)) != NULL) {
                    memcpy(s->name, prefix, plen);
                    s->name[plen] = '\0';
                    s->addr = saddr;
                    s->size = 0;
                    s->defined = true;
                    vs = binary_section_at_va(b, saddr);
                    s->type = (vs && (vs->flags & BIN_SEC_EXEC)) ? 2 : 1;
                }
            }
        }
    }
    pos += (size_t)termsz;
    if (pos >= tsize) return;
    {
        int nc = t[pos++];
        int ci;
        for (ci = 0; ci < nc; ci++) {
            size_t ls = pos, ll = 0, k;
            uint64_t child = 0;
            bool bad = false;
            while (pos < tsize && t[pos]) {
                if (t[pos] < 32 || t[pos] >= 127) bad = true;
                pos++; ll++;
            }
            if (pos >= tsize) return;
            pos++; /* NUL */
            if (plen + ll >= 96) bad = true; /* would not fit BinSymbol.name */
            if (!bad) for (k = 0; k < ll; k++) prefix[plen + k] = (char)t[ls + k];
            if (!trie_uleb(t, tsize, &pos, &child)) return;
            if (!bad && child < (uint64_t)tsize)
                trie_walk(b, t, tsize, (size_t)child, prefix, plen + ll, depth + 1, budget, text_base);
            if (*budget <= 0) return;
        }
    }
}

static void parse_macho_export_trie(BinaryFile *b, size_t off, uint32_t size, uint64_t text_base) {
    char prefix[96];
    int budget = 100000;
    size_t tsize;
    if (!off || !size || off >= b->len) return;
    tsize = size;
    if (tsize > b->len - off) tsize = b->len - off;
    prefix[0] = '\0';
    /* trie addresses are offsets from the __TEXT vmaddr, which for a
       dylib is 0 even though scalpel's image_base may fall back to the
       lowest section address */
    trie_walk(b, b->data + off, tsize, 0, prefix, 0, 0, &budget, text_base);
}

/* LC_FUNCTION_STARTS: uleb128 deltas between successive function start
   offsets from the __TEXT vmaddr; a zero delta terminates the table. */
static int fstarts_push(uint64_t **arr, int *n, int *cap, uint64_t va) {
    if (*n >= *cap) {
        int nc = *cap ? *cap * 2 : 1024;
        uint64_t *na = (uint64_t *)realloc(*arr, (size_t)nc * sizeof(uint64_t));
        if (!na) return 0;
        *arr = na; *cap = nc;
    }
    (*arr)[(*n)++] = va;
    return 1;
}
/* __unwind_info index (compact_unwind_encoding.h): 28-byte header
   (version, commonEncodings off/count, personality off/count, index
   offset, index count), then 12-byte entries (functionOffset,
   second-level page offset, lsda offset); the last entry is an end
   sentinel. Pages: regular (kind 2, absolute functionOffsets) and
   compressed (kind 3, deltas from the level-1 functionOffset in the
   low 24 bits). Every collected offset is a genuine function start,
   though ld64 may omit entries for FP-chained functions, so coverage
   can be partial. Appends to the same fstarts list as
   LC_FUNCTION_STARTS. */
static void parse_macho_unwind_starts(BinaryFile *b, const BinSection *sec, uint64_t text_base) {
    const uint8_t *d = b->data; size_t len = b->len; bool le = b->little_endian;
    size_t base, ssize, idx_off;
    uint32_t idx_cnt, i;
    int n = 0, cap = 0;
    uint64_t *arr = NULL;
    if (!sec || sec->file_size < 28 || !in_range(len, sec->file_off, sec->file_size)) return;
    base = (size_t)sec->file_off; ssize = (size_t)sec->file_size;
    if (rd32(d, len, base + 0, le) != 1) return;      /* UNWIND_SECTION_VERSION */
    idx_off = rd32(d, len, base + 20, le);
    idx_cnt = rd32(d, len, base + 24, le);
    if (idx_off > ssize) return;
    if (idx_cnt > 262144) idx_cnt = 262144;
    for (i = 0; i + 1 < idx_cnt; i++) {               /* last entry: sentinel */
        size_t eo = base + idx_off + (size_t)i * 12;
        uint32_t fo, pg;
        if (eo < base || eo + 12 > base + ssize || !in_range(len, eo, 12)) break;
        fo = rd32(d, len, eo + 0, le);
        pg = rd32(d, len, eo + 4, le);
        if (!pg) {
            if (fo && !fstarts_push(&arr, &n, &cap, text_base + fo)) break;
            continue;
        }
        if (pg < ssize) {
            size_t po = base + pg;
            uint32_t kind, j;
            uint16_t epo, ecnt;
            if (po + 8 > base + ssize || !in_range(len, po, 8)) continue;
            kind = rd32(d, len, po + 0, le);
            epo = (uint16_t)rd16(d, len, po + 4, le);
            ecnt = (uint16_t)rd16(d, len, po + 6, le);
            if (kind == 2) {                          /* regular page */
                for (j = 0; j < ecnt; j++) {
                    size_t x = po + epo + (size_t)j * 8;
                    uint32_t v;
                    if (x < po || x + 4 > base + ssize || !in_range(len, x, 4)) break;
                    v = rd32(d, len, x, le);
                    if (v && !fstarts_push(&arr, &n, &cap, text_base + v)) break;
                }
            } else if (kind == 3) {                   /* compressed page */
                for (j = 0; j < ecnt; j++) {
                    size_t x = po + epo + (size_t)j * 4;
                    uint32_t v;
                    if (x < po || x + 4 > base + ssize || !in_range(len, x, 4)) break;
                    v = fo + (rd32(d, len, x, le) & 0x00FFFFFFu);
                    if (v && !fstarts_push(&arr, &n, &cap, text_base + v)) break;
                }
            }
        }
    }
    if (!n) { free(arr); return; }
    {
        uint64_t *na = (uint64_t *)realloc(b->fstarts, (size_t)(b->nfstarts + n) * sizeof(uint64_t));
        if (na) {
            memcpy(na + b->nfstarts, arr, (size_t)n * sizeof(uint64_t));
            b->fstarts = na;
            b->nfstarts += n;
        }
    }
    free(arr);
}
static void parse_macho_fstarts(BinaryFile *b, size_t off, uint32_t size, uint64_t text_base) {
    const uint8_t *t;
    size_t tsize, pos = 0;
    uint64_t cum = 0;
    int n = 0, cap = 0;
    uint64_t *arr = NULL;
    if (!off || !size || off >= b->len) return;
    t = b->data + off;
    tsize = size;
    if (tsize > b->len - off) tsize = b->len - off;
    while (pos < tsize && n < 262144) {
        uint64_t delta = 0, prev = cum;
        if (!trie_uleb(t, tsize, &pos, &delta)) break;
        if (!delta) break;
        cum += delta;
        if (cum < prev) break; /* overflow: hostile stream */
        if (n >= cap) {
            int nc = cap ? cap * 2 : 1024;
            uint64_t *na = (uint64_t *)realloc(arr, (size_t)nc * sizeof(uint64_t));
            if (!na) break;
            arr = na; cap = nc;
        }
        arr[n++] = text_base + cum;
    }
    if (!n) { free(arr); return; }
    b->fstarts = arr;
    b->nfstarts = n;
}
/* Format "platform X.Y[.Z] (SDK A.B[.C])" from LC_BUILD_VERSION /
   LC_VERSION_MIN_* fields (versions packed major<<16 | minor<<8 |
   patch; patch shown only when nonzero, matching otool style).
   have_sdk=0 (or sdk==0) formats without the SDK part. */
static void macho_format_target(BinaryFile *b, uint32_t plat, uint32_t minos,
                                uint32_t sdkv, int have_sdk) {
    static const char *const pnames[] = {
        "", "macOS", "iOS", "tvOS", "watchOS", "bridgeOS", "Mac Catalyst",
        "iOS Simulator", "tvOS Simulator", "watchOS Simulator", "DriverKit",
        "visionOS", "visionOS Simulator"
    };
    char mn[24], sn[24];
    const char *pn = (plat >= 1 && plat <= 12) ? pnames[plat] : "unknown platform";
    if (minos & 0xFFu)
        snprintf(mn, sizeof mn, "%u.%u.%u", minos >> 16, (minos >> 8) & 0xFFu, minos & 0xFFu);
    else
        snprintf(mn, sizeof mn, "%u.%u", minos >> 16, (minos >> 8) & 0xFFu);
    if (have_sdk && sdkv) {
        if (sdkv & 0xFFu)
            snprintf(sn, sizeof sn, "%u.%u.%u", sdkv >> 16, (sdkv >> 8) & 0xFFu, sdkv & 0xFFu);
        else
            snprintf(sn, sizeof sn, "%u.%u", sdkv >> 16, (sdkv >> 8) & 0xFFu);
        snprintf(b->target, sizeof b->target, "%s %s (SDK %s)", pn, mn, sn);
    } else {
        snprintf(b->target, sizeof b->target, "%s %s", pn, mn);
    }
}
static void parse_macho_at(BinaryFile *b, size_t base, bool is64, bool le) {
    const uint8_t *d = b->data; size_t len = b->len;
    uint32_t ncmds = 0, i;
    size_t cmds_off, cur;
    uint64_t text_vmaddr = 0;
    uint64_t seg_vmaddr[64], seg_fileoff[64];
    int nseg_seen = 0;
    size_t fixoff = 0;
    uint32_t fixsize = 0;
    size_t bind_off = 0, weak_off = 0, lazy_off = 0;
    uint32_t bind_size = 0, weak_size = 0, lazy_size = 0;
    size_t exp_trie_off = 0;
    uint32_t exp_trie_size = 0;
    size_t fs_off = 0;
    uint32_t fs_size = 0;
    size_t mt_symoff = 0, mt_stroff = 0, ind_off = 0;
    uint32_t mt_nsyms = 0, mt_strsize = 0, ind_count = 0;
    StubSec stub_secs[32];
    int nstub_secs = 0;
    if (is64) {
        if (!in_range(len, base, 32)) return;
        b->arch = macho_arch(rd32(d, len, base + 4, le));
        ncmds = rd32(d, len, base + 16, le);
        cmds_off = base + 32;
    } else {
        if (!in_range(len, base, 28)) return;
        b->arch = macho_arch(rd32(d, len, base + 4, le));
        ncmds = rd32(d, len, base + 16, le);
        cmds_off = base + 28;
    }
    cur = cmds_off;
    for (i = 0; i < ncmds; i++) {
        uint32_t cmd, cmdsize;
        if (!in_range(len, cur, 8)) break;
        cmd = rd32(d, len, cur + 0, le);
        cmdsize = rd32(d, len, cur + 4, le);
        if (cmdsize < 8) break;
        if ((uint64_t)cmdsize > (uint64_t)(len - cur)) break; /* walk stays in-file */
        if (cmd == 0x19 && is64) { /* LC_SEGMENT_64 */
            char segname[16]; int k;
            uint64_t vmaddr, vmsize, fileoff, filesize; uint32_t nsects, initprot;
            if (!in_range(len, cur, 72)) break; /* fixed part: cmd..flags */
            for (k = 0; k < 16; k++) { char c = (char)d[cur + 8 + k]; segname[k] = (c >= 32 && c < 127) ? c : '\0'; if (!c) break; }
            segname[15] = '\0';
            vmaddr = rd64(d, len, cur + 24, le);
            vmsize = rd64(d, len, cur + 32, le);
            fileoff = rd64(d, len, cur + 40, le);
            filesize = rd64(d, len, cur + 48, le);
            initprot = rd32(d, len, cur + 60, le);
            nsects = rd32(d, len, cur + 64, le);
            if (!strcmp(segname, "__TEXT")) text_vmaddr = vmaddr;
            if (nseg_seen < 64) {
                seg_vmaddr[nseg_seen] = vmaddr;
                seg_fileoff[nseg_seen] = (uint64_t)base + fileoff;
                nseg_seen++;
            }
            if (nsects == 0 && filesize && (initprot & 4)) {
                BinSection *s = add_section(b);
                if (s) {
                    snprintf(s->name, sizeof s->name, "%s", segname);
                    s->vaddr = vmaddr; s->mem_size = vmsize;
                    s->file_off = base + (size_t)fileoff; s->file_size = filesize;
                    s->flags = BIN_SEC_READ | BIN_SEC_ALLOC;
                    if (initprot & 4) s->flags |= BIN_SEC_EXEC;
                    if (initprot & 2) s->flags |= BIN_SEC_WRITE;
                }
            } else {
                uint32_t j;
                for (j = 0; j < nsects; j++) {
                    size_t so = cur + 72 + (size_t)j * 80;
                    BinSection *s; int k2;
                    if (!in_range(len, so, 80)) break;
                    s = add_section(b);
                    if (!s) break;
                    for (k2 = 0; k2 < 16; k2++) { char c = (char)d[so + k2]; s->name[k2] = (c >= 32 && c < 127) ? c : '\0'; if (!c) break; }
                    s->name[16] = '\0';
                    s->vaddr = rd64(d, len, so + 32, le);
                    s->mem_size = rd64(d, len, so + 40, le);
                    { uint32_t off32 = rd32(d, len, so + 48, le);
                      uint32_t fl = rd32(d, len, so + 64, le);
                      bool zerofill = ((fl & 0xFFu) == 1u || (fl & 0xFFu) == 0x12u);
                      bool code_named = !strcmp(s->name, "__text") || !strcmp(s->name, "__stubs") ||
                                        !strcmp(s->name, "__stub_helper") || !strcmp(s->name, "__init_offsets");
                      s->file_off = base + off32;
                      s->file_size = zerofill ? 0 : s->mem_size;
                      s->flags = BIN_SEC_READ | BIN_SEC_ALLOC;
                      if (initprot & 2) s->flags |= BIN_SEC_WRITE;
                      /* exec is per-section, not per-segment: only pure-
                         instruction sections (or known code names) run */
                      if ((initprot & 4) && ((fl & 0x80000000u) || code_named))
                          s->flags |= BIN_SEC_EXEC;
                    }
                    if (nstub_secs < 32 &&
                        (!strcmp(s->name, "__stubs") ||
                         (rd32(d, len, so + 64, le) & 0xFFu) == 6u ||
                         (rd32(d, len, so + 64, le) & 0xFFu) == 7u)) {
                        StubSec *ss = &stub_secs[nstub_secs++];
                        memset(ss, 0, sizeof *ss);
                        snprintf(ss->name, sizeof ss->name, "%s", s->name);
                        ss->addr = s->vaddr; ss->size = s->mem_size;
                        ss->flags = rd32(d, len, so + 64, le);
                        ss->res1 = rd32(d, len, so + 68, le);
                        ss->res2 = rd32(d, len, so + 72, le);
                    }
                }
            }
        } else if (cmd == 0x1 && !is64) { /* LC_SEGMENT */
            char segname[16]; int k;
            uint32_t vmaddr, vmsize, fileoff, filesize, nsects, initprot;
            if (!in_range(len, cur, 56)) break; /* fixed part: cmd..flags */
            for (k = 0; k < 16; k++) { char c = (char)d[cur + 8 + k]; segname[k] = (c >= 32 && c < 127) ? c : '\0'; if (!c) break; }
            segname[15] = '\0';
            vmaddr = rd32(d, len, cur + 24, le);
            vmsize = rd32(d, len, cur + 28, le);
            fileoff = rd32(d, len, cur + 32, le);
            filesize = rd32(d, len, cur + 36, le);
            initprot = rd32(d, len, cur + 44, le);
            nsects = rd32(d, len, cur + 48, le);
            if (!strcmp(segname, "__TEXT")) text_vmaddr = vmaddr;
            if (nseg_seen < 64) {
                seg_vmaddr[nseg_seen] = (uint64_t)vmaddr;
                seg_fileoff[nseg_seen] = (uint64_t)base + fileoff;
                nseg_seen++;
            }
            if (nsects == 0 && filesize) {
                BinSection *s = add_section(b);
                if (s) {
                    snprintf(s->name, sizeof s->name, "%s", segname);
                    s->vaddr = vmaddr; s->mem_size = vmsize;
                    s->file_off = base + fileoff; s->file_size = filesize;
                    s->flags = BIN_SEC_READ | BIN_SEC_ALLOC;
                    if (initprot & 4) s->flags |= BIN_SEC_EXEC;
                    if (initprot & 2) s->flags |= BIN_SEC_WRITE;
                }
            } else {
                uint32_t j;
                for (j = 0; j < nsects; j++) {
                    size_t so = cur + 56 + (size_t)j * 68;
                    BinSection *s; int k2;
                    if (!in_range(len, so, 68)) break;
                    s = add_section(b);
                    if (!s) break;
                    for (k2 = 0; k2 < 16; k2++) { char c = (char)d[so + k2]; s->name[k2] = (c >= 32 && c < 127) ? c : '\0'; if (!c) break; }
                    s->name[16] = '\0';
                    s->vaddr = rd32(d, len, so + 32, le);
                    s->mem_size = rd32(d, len, so + 36, le);
                    s->file_off = base + rd32(d, len, so + 40, le);
                    { uint32_t fl32 = rd32(d, len, so + 56, le);
                      bool zf = ((fl32 & 0xFFu) == 1u || (fl32 & 0xFFu) == 0x12u);
                      bool cn = !strcmp(s->name, "__text") || !strcmp(s->name, "__stubs") ||
                                !strcmp(s->name, "__stub_helper");
                      s->file_size = zf ? 0 : s->mem_size;
                      s->flags = BIN_SEC_READ | BIN_SEC_ALLOC;
                      if (initprot & 2) s->flags |= BIN_SEC_WRITE;
                      if ((initprot & 4) && ((fl32 & 0x80000000u) || cn))
                          s->flags |= BIN_SEC_EXEC;
                    }
                    if (nstub_secs < 32 &&
                        (!strcmp(s->name, "__stubs") ||
                         (rd32(d, len, so + 56, le) & 0xFFu) == 6u ||
                         (rd32(d, len, so + 56, le) & 0xFFu) == 7u)) {
                        StubSec *ss = &stub_secs[nstub_secs++];
                        memset(ss, 0, sizeof *ss);
                        snprintf(ss->name, sizeof ss->name, "%s", s->name);
                        ss->addr = s->vaddr; ss->size = s->mem_size;
                        ss->flags = rd32(d, len, so + 56, le);
                        ss->res1 = rd32(d, len, so + 60, le);
                        ss->res2 = rd32(d, len, so + 64, le);
                    }
                }
            }
        } else if (cmd == 0x2) { /* LC_SYMTAB */
            size_t symoff, stroff;
            uint32_t nsyms, strsize, j;
            symoff = base + rd32(d, len, cur + 8, le);
            nsyms = rd32(d, len, cur + 12, le);
            stroff = base + rd32(d, len, cur + 16, le);
            strsize = rd32(d, len, cur + 20, le);
            mt_symoff = symoff; mt_nsyms = nsyms; mt_stroff = stroff; mt_strsize = strsize;
            if (nsyms > 100000) nsyms = 100000;
            for (j = 0; j < nsyms; j++) {
                size_t eo = symoff + (size_t)j * (is64 ? 16 : 12);
                uint32_t n_strx; uint64_t val;
                BinSymbol *sym;
                const uint8_t *strtab = NULL; size_t strtab_len = 0;
                if (!in_range(len, eo, is64 ? 16 : 12)) break;
                if (in_range(len, stroff, strsize)) { strtab = d + stroff; strtab_len = strsize; }
                n_strx = rd32(d, len, eo + 0, le);
                if (is64) val = rd64(d, len, eo + 8, le);
                else val = rd32(d, len, eo + 8, le);
                if (n_strx == 0) continue;
                sym = add_symbol(b);
                if (!sym) break;
                copy_name(sym->name, sizeof sym->name, strtab, strtab_len, n_strx);
                sym->addr = val; sym->size = 0;
                {
                    /* Mach-O has no FUNC type: n_type N_SECT (0x0E) symbols
                       inside executable sections are function candidates,
                       other defined symbols read as objects. */
                    uint8_t n_type = d[eo + 4];
                    const BinSection *vs = binary_section_at_va(b, val);
                    sym->defined = ((n_type & 0x0E) == 0x0E || (n_type & 0x0E) == 0x02); /* N_SECT/N_ABS; VA 0 is valid in .o */
                    if (sym->defined && vs && (vs->flags & BIN_SEC_EXEC)) sym->type = 2;
                    else if (sym->defined) sym->type = 1;
                    else sym->type = 0;
                }
                if (b->nsym >= 20000) break;
            }
        } else if (cmd == 0xBu && cmdsize >= 64) { /* LC_DYSYMTAB */
            ind_off = base + rd32(d, len, cur + 56, le);
            ind_count = rd32(d, len, cur + 60, le);
        } else if (cmd == 0x80000034u) { /* LC_DYLD_CHAINED_FIXUPS */
            fixoff = base + rd32(d, len, cur + 8, le);
            fixsize = rd32(d, len, cur + 12, le);
        } else if (cmd == 0x80000033u && cmdsize >= 16) { /* LC_DYLD_EXPORTS_TRIE */
            exp_trie_off = base + rd32(d, len, cur + 8, le);
            exp_trie_size = rd32(d, len, cur + 12, le);
        } else if (((cmd & 0x7FFFFFFFu) == 0x20u || (cmd & 0x7FFFFFFFu) == 0x22u) && cmdsize >= 48) {
            /* LC_DYLD_INFO / LC_DYLD_INFO_ONLY: export_off/size at +40/+44 */
            if (!exp_trie_size) {
                exp_trie_off = base + rd32(d, len, cur + 40, le);
                exp_trie_size = rd32(d, len, cur + 44, le);
            }
            /* classic bind streams: bind +16/+20, weak +24/+28, lazy +32/+36 */
            bind_off = base + rd32(d, len, cur + 16, le);
            bind_size = rd32(d, len, cur + 20, le);
            weak_off = base + rd32(d, len, cur + 24, le);
            weak_size = rd32(d, len, cur + 28, le);
            lazy_off = base + rd32(d, len, cur + 32, le);
            lazy_size = rd32(d, len, cur + 36, le);
        } else if ((cmd & 0x7FFFFFFFu) == 0x1Du && cmdsize >= 16) { /* LC_CODE_SIGNATURE */
            b->codesig_off = base + rd32(d, len, cur + 8, le);
            b->codesig_size = rd32(d, len, cur + 12, le);
        } else if (((cmd & 0x7FFFFFFFu) == 0xCu || (cmd & 0x7FFFFFFFu) == 0x18u ||
                    (cmd & 0x7FFFFFFFu) == 0x1Fu) && cmdsize >= 24) {
            /* LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB / LC_REEXPORT_DYLIB:
               lc_str name offset at +8 from command start */
            uint32_t noff = rd32(d, len, cur + 8, le);
            size_t ns = cur + noff;
            if (noff && noff < cmdsize && ns < cur + cmdsize) {
                size_t lim = cur + cmdsize;
                if (lim > len) lim = len;
                if (ns < lim) libs_append(b, (const char *)d + ns, lim - ns);
            }
        } else if ((cmd & 0x7FFFFFFFu) == 0x1Cu && cmdsize >= 12) { /* LC_RPATH */
            uint32_t noff = rd32(d, len, cur + 8, le);
            size_t ns = cur + noff;
            if (noff && noff < cmdsize && ns < cur + cmdsize) {
                size_t lim = cur + cmdsize;
                if (lim > len) lim = len;
                if (ns < lim) strlist_append(b->rpath, sizeof b->rpath, (const char *)d + ns, lim - ns);
            }
        } else if ((cmd & 0x7FFFFFFFu) == 0xD && cmdsize >= 12) { /* LC_ID_DYLIB */
            uint32_t noff = rd32(d, len, cur + 8, le);
            size_t ns = cur + noff;
            if (noff && noff < cmdsize && ns < cur + cmdsize && !b->soname[0]) {
                size_t lim = cur + cmdsize;
                size_t q = 0;
                if (lim > len) lim = len;
                while (q + 1 < sizeof b->soname && ns + q < lim) {
                    uint8_t c = d[ns + q];
                    if (!c || c < 32 || c >= 127) break;
                    b->soname[q++] = (char)c;
                }
                b->soname[q] = '\0';
            }
        } else if ((cmd & 0x7FFFFFFFu) == 0x1Bu && cmdsize >= 24) { /* LC_UUID */
            if (!b->build_id[0] && in_range(len, cur + 8, 16)) {
                static const char hexd[] = "0123456789abcdef";
                int hi;
                for (hi = 0; hi < 16; hi++) {
                    uint8_t ub = d[cur + 8 + hi];
                    b->build_id[hi * 2] = hexd[ub >> 4];
                    b->build_id[hi * 2 + 1] = hexd[ub & 0xF];
                }
                b->build_id[32] = '\0';
            }
        } else if ((cmd & 0x7FFFFFFFu) == 0x32u && cmdsize >= 24) { /* LC_BUILD_VERSION */
            macho_format_target(b, rd32(d, len, cur + 8, le), rd32(d, len, cur + 12, le),
                                rd32(d, len, cur + 16, le), 1);
        } else if (((cmd & 0x7FFFFFFFu) == 0x24u || (cmd & 0x7FFFFFFFu) == 0x25u ||
                    (cmd & 0x7FFFFFFFu) == 0x2Fu || (cmd & 0x7FFFFFFFu) == 0x30u) && cmdsize >= 16) {
            /* LC_VERSION_MIN_*: legacy fallback (LC_BUILD_VERSION wins
               when both appear); sdk field is zero in old reserved form */
            if (!b->target[0]) {
                uint32_t mc = cmd & 0x7FFFFFFFu;
                uint32_t plat = mc == 0x24u ? 1 : mc == 0x25u ? 2 : mc == 0x2Fu ? 3 : 4;
                macho_format_target(b, plat, rd32(d, len, cur + 8, le),
                                    rd32(d, len, cur + 12, le), 1);
            }
        } else if ((cmd & 0x7FFFFFFFu) == 0x26u && cmdsize >= 16) { /* LC_FUNCTION_STARTS */
            fs_off = base + rd32(d, len, cur + 8, le);
            fs_size = rd32(d, len, cur + 12, le);
        } else if ((cmd & 0x7FFFFFFFu) == 0x28 && is64) { /* LC_MAIN (LC_REQ_DYLD bit masked) */
            uint64_t entryoff = rd64(d, len, cur + 8, le);
            if (text_vmaddr && entryoff) b->entry = text_vmaddr + entryoff;
        } else if ((cmd & 0x7FFFFFFFu) == 0x28 && !is64) {
            uint32_t entryoff = rd32(d, len, cur + 8, le);
            if (text_vmaddr && entryoff) b->entry = text_vmaddr + entryoff;
        }
        cur += cmdsize;
    }
    if (b->image_base == 0 && text_vmaddr) b->image_base = text_vmaddr; /* __TEXT segment base */
    if (b->image_base == 0) {
        int k; uint64_t low = UINT64_MAX;
        for (k = 0; k < b->nsec; k++) if (b->secs[k].vaddr && b->secs[k].vaddr < low) low = b->secs[k].vaddr;
        b->image_base = (low != UINT64_MAX) ? low : 0;
    }
    /* entry fallback: first exec section start */
    if (b->entry == 0) {
        int k;
        for (k = 0; k < b->nsec; k++)
            if ((b->secs[k].flags & BIN_SEC_EXEC) && b->secs[k].vaddr) { b->entry = b->secs[k].vaddr; break; }
    }
    if (fixoff)
        parse_macho_chain_imports(b, fixoff, fixsize, text_vmaddr, seg_vmaddr, seg_fileoff, nseg_seen);
    if (ind_off && mt_nsyms)
        parse_macho_stub_names(b, ind_off, ind_count, mt_symoff, mt_nsyms, mt_stroff, mt_strsize,
                               is64, stub_secs, nstub_secs);
    if (bind_size)
        macho_bind_stream(b, bind_off, bind_size, false, seg_vmaddr, nseg_seen, is64 ? 8 : 4);
    if (weak_size)
        macho_bind_stream(b, weak_off, weak_size, false, seg_vmaddr, nseg_seen, is64 ? 8 : 4);
    if (lazy_size)
        macho_bind_stream(b, lazy_off, lazy_size, true, seg_vmaddr, nseg_seen, is64 ? 8 : 4);
    if (exp_trie_off && exp_trie_size)
        parse_macho_export_trie(b, exp_trie_off, exp_trie_size, text_vmaddr);
    if (fs_off && fs_size)
        parse_macho_fstarts(b, fs_off, fs_size, text_vmaddr);
    {
        const BinSection *uwsec = NULL;
        int ui;
        for (ui = 0; ui < b->nsec; ui++)
            if (!strcmp(b->secs[ui].name, "__unwind_info")) { uwsec = &b->secs[ui]; break; }
        if (uwsec) parse_macho_unwind_starts(b, uwsec, text_vmaddr);
    }
    /* Constructor tables: __init_offsets (u32 offsets from the __TEXT
       vmaddr) and __mod_init_func (pointer-sized VAs) name the pre-main
       initializers dyld runs. Skipped when a defined symbol already
       names the address (unstripped binaries keep the real name). */
    {
        int sj;
        for (sj = 0; sj < b->nsec; sj++) {
            const BinSection *s = &b->secs[sj];
            int is_off = !strcmp(s->name, "__init_offsets");
            int is_ptr = !strcmp(s->name, "__mod_init_func");
            uint64_t k, cnt;
            size_t esz;
            if (!is_off && !is_ptr) continue;
            esz = is_off ? 4 : (is64 ? 8 : 4);
            cnt = s->file_size / esz;
            if (cnt > 256) cnt = 256;
            for (k = 0; k < cnt; k++) {
                size_t eo = s->file_off + (size_t)k * esz;
                uint64_t va;
                BinSymbol *sym;
                const BinSection *vs;
                int si2, dup = 0;
                if (!in_range(len, eo, esz)) break;
                if (is_off) va = text_vmaddr + rd32(d, len, eo, le);
                else va = is64 ? rd64(d, len, eo, le) : rd32(d, len, eo, le);
                if (!va) continue;
                vs = binary_section_at_va(b, va);
                if (!vs) continue;
                for (si2 = 0; si2 < b->nsym; si2++)
                    if (b->syms[si2].addr == va && b->syms[si2].defined) { dup = 1; break; }
                if (dup) continue;
                sym = add_symbol(b);
                if (!sym) break;
                snprintf(sym->name, sizeof sym->name, "%s_%llu",
                         is_off ? "init_offset" : "mod_init_func", (unsigned long long)k);
                sym->addr = va;
                sym->size = 0;
                sym->defined = true;
                sym->type = (vs->flags & BIN_SEC_EXEC) ? 2 : 1;
            }
        }
    }
}

/* ---------------- dispatch / load ---------------- */
static uint32_t peek_be32(const uint8_t *d, size_t len, size_t off) {
    if (!in_range(len, off, 4)) return 0;
    return ((uint32_t)d[off] << 24) | ((uint32_t)d[off + 1] << 16) |
           ((uint32_t)d[off + 2] << 8) | (uint32_t)d[off + 3];
}

/* Parse the image already owned by b. During a workspace switch the old
   file stays live, so avoid a second full copy of the incoming file. */
static bool parse_loaded(BinaryFile *b) {
    const uint8_t *data = b->data;
    size_t len = b->len;
    uint32_t m;
    b->little_endian = true;
    b->format = BIN_RAW;
    b->arch = ARCH_UNKNOWN;

    if (len >= 4 && !memcmp(data, "\x7F" "ELF", 4)) {
        int cls = (len > 4) ? data[4] : 0;
        int enc = (len > 5) ? data[5] : 1;
        b->little_endian = (enc != 2);
        if (cls == 2) { b->is64 = true; b->format = BIN_ELF64; }
        else if (cls == 1) { b->is64 = false; b->format = BIN_ELF32; }
        else { snprintf(b->load_error, sizeof b->load_error, "ELF class %d unsupported", cls); return true; }
        parse_elf(b);
        return true;
    }
    if (len >= 0x40 && data[0] == 'M' && data[1] == 'Z') {
        size_t pe = (size_t)(data[0x3C] | (data[0x3D] << 8) | (data[0x3E] << 16) | ((uint32_t)data[0x3F] << 24));
        if (in_range(len, pe, 4) && !memcmp(data + pe, "PE\0\0", 4)) {
            b->format = BIN_PE64; /* refined by optional-header magic in parse */
            parse_pe(b);
            return true;
        }
    }
    m = peek_be32(data, len, 0);
    if (m == 0xFEEDFACFu || m == 0xCFFAEDFEu || m == 0xFEEDFACEu || m == 0xCEFAEDFEu) {
        b->is64 = (m == 0xFEEDFACFu || m == 0xCFFAEDFEu);
        b->little_endian = (m == 0xCFFAEDFEu || m == 0xCEFAEDFEu);
        b->format = b->is64 ? BIN_MACHO64 : BIN_MACHO32;
        parse_macho_at(b, 0, b->is64, b->little_endian);
        return true;
    }
    if (m == 0xCAFEBABEu) { /* fat: pick a 64-bit slice if present, else slice 0 */
        size_t base = 0; bool found64 = false;
        uint32_t nfat = peek_be32(data, len, 4), i;
        if (nfat > 64) nfat = 64;
        b->format = BIN_FAT;
        for (i = 0; i < nfat; i++) {
            size_t ao = 8 + (size_t)i * 20;
            const char *an;
            uint32_t cput, csub;
            if (!in_range(len, ao, 4)) break;
            cput = peek_be32(data, len, ao);
            csub = in_range(len, ao + 4, 4) ? peek_be32(data, len, ao + 4) : 0;
            an = binary_arch_name(macho_arch(cput));
            if (cput == 0x0100000Cu && (csub & 0x00FFFFFFu) == 2) an = "ARM64e";
            else if (cput == 0x0100000Cu && (csub & 0x00FFFFFFu) == 12) an = "ARM64e.x1";
            strlist_append(b->slices, sizeof b->slices, an, strlen(an));
        }
        for (i = 0; i < nfat; i++) {
            size_t ao = 8 + (size_t)i * 20;
            uint32_t cputype = peek_be32(data, len, ao);
            uint32_t off = peek_be32(data, len, ao + 8);
            bool is64a = (cputype & 0x01000000u) != 0;
            if (i == 0 || (is64a && !found64)) { base = off; found64 = is64a; if (is64a) break; }
        }
        if (in_range(len, base, 4)) {
            uint32_t sm = peek_be32(data, len, base);
            b->is64 = (sm == 0xFEEDFACFu || sm == 0xCFFAEDFEu);
            b->little_endian = (sm == 0xCFFAEDFEu || sm == 0xCEFAEDFEu);
            if (b->little_endian || sm == 0xFEEDFACEu || sm == 0xCFFAEDFEu ||
                sm == 0xFEEDFACFu || sm == 0xCEFAEDFEu)
                parse_macho_at(b, base, b->is64, b->little_endian);
            else
                snprintf(b->load_error, sizeof b->load_error, "fat slice is not Mach-O");
        } else {
            snprintf(b->load_error, sizeof b->load_error, "fat slice offset out of range");
        }
        return true;
    }
    if (len >= 20) { /* COFF object: known machine, sane counts, section table in file */
        uint16_t cmach = (uint16_t)(data[0] | (data[1] << 8));
        uint16_t cnsec = (uint16_t)(data[2] | (data[3] << 8));
        uint16_t copt = (uint16_t)(data[16] | (data[17] << 8));
        int known = (cmach == 0x8664 || cmach == 0xAA64 || cmach == 0x14C || cmach == 0x1C0);
        if (known && cnsec >= 1 && cnsec <= 96 && copt <= 512 &&
            in_range(len, 20 + (size_t)copt, (size_t)cnsec * 40) &&
            data[20 + copt] >= 32 && data[20 + copt] < 127) {
            parse_coff(b);
            return true;
        }
    }
    /* RAW: one synthetic section over the whole file so every view works */
    {
        BinSection *s = add_section(b);
        if (s) {
            snprintf(s->name, sizeof s->name, "(raw)");
            s->vaddr = 0; s->file_off = 0;
            s->file_size = len; s->mem_size = len;
            s->flags = BIN_SEC_READ | BIN_SEC_EXEC | BIN_SEC_ALLOC;
        }
    }
    return true;
}

bool binary_parse(BinaryFile *b, const uint8_t *data, size_t len) {
    if (!b || !data || len == 0) return false;
    /* Forgiving reset (existing contract: b may be uninitialized).
       Callers reusing a struct must binary_free() it first. */
    memset(b, 0, sizeof *b);
    b->data = (uint8_t *)malloc(len);
    if (!b->data) return false;
    memcpy(b->data, data, len);
    b->len = len;
    return parse_loaded(b);
}

bool binary_load(BinaryFile *b, const char *path) {
    FILE *f;
    long sz;
    uint8_t *buf;
    if (!b) return false;
    memset(b, 0, sizeof *b); /* forgiving reset; see binary_parse */
    if (!path || !path[0]) { snprintf(b->load_error, sizeof b->load_error, "no path given"); return false; }
    f = fopen(path, "rb");
    if (!f) { snprintf(b->load_error, sizeof b->load_error, "cannot open file"); return false; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); snprintf(b->load_error, sizeof b->load_error, "cannot seek file"); return false; }
    sz = ftell(f);
    if (sz <= 0 || sz > (long)512 * 1024 * 1024) {
        fclose(f);
        snprintf(b->load_error, sizeof b->load_error, "file empty or too large");
        return false;
    }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); snprintf(b->load_error, sizeof b->load_error, "cannot seek file"); return false; }
    buf = (uint8_t *)malloc((size_t)sz);
    if (!buf) { fclose(f); snprintf(b->load_error, sizeof b->load_error, "out of memory"); return false; }
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf); fclose(f);
        snprintf(b->load_error, sizeof b->load_error, "short read");
        return false;
    }
    if (fgetc(f) != EOF || ferror(f)) {
        free(buf); fclose(f);
        snprintf(b->load_error, sizeof b->load_error, "file changed during read");
        return false;
    }
    fclose(f);
    b->data = buf;
    b->len = (size_t)sz;
    snprintf(b->path, sizeof b->path, "%s", path);
    return parse_loaded(b);
}

/* ---------------- synthetic demo ELF64 ---------------- */
static void pw16(uint8_t *d, size_t off, uint16_t v) { d[off] = (uint8_t)v; d[off + 1] = (uint8_t)(v >> 8); }
static void pw32(uint8_t *d, size_t off, uint32_t v) { pw16(d, off, (uint16_t)v); pw16(d, off + 2, (uint16_t)(v >> 16)); }
static void pw64(uint8_t *d, size_t off, uint64_t v) { pw32(d, off, (uint32_t)v); pw32(d, off + 4, (uint32_t)(v >> 32)); }
static size_t strtab_put(uint8_t *tab, size_t used, const char *s) {
    size_t n = strlen(s) + 1;
    memcpy(tab + used, s, n);
    return used + n;
}

bool binary_make_demo(uint8_t **out, size_t *out_len) {
    enum { SZ = 0x2000, ROD_OFF = 0x100, TXT_OFF = 0x1000, DAT_OFF = 0x1200,
           STR_OFF = 0x1400, SYM_OFF = 0x1440, SHS_OFF = 0x1500, SH_OFF = 0x1600,
           ROD_VA = 0x402000, TXT_VA = 0x401000, DAT_VA = 0x403000 };
    uint8_t *d = (uint8_t *)calloc(1, SZ);
    uint8_t *code, *rodata, *data_sec;
    size_t p = 0, call_patch = 0, helper_pos = 0, lea_pos = 0;
    size_t str_used = 1, o_start = 0, o_helper = 0, o_banner = 0, o_marker = 0;
    size_t shs_used = 1, n_text = 0, n_rodata = 0, n_data = 0, n_symtab = 0, n_strtab = 0, n_shstrtab = 0;
    uint32_t lcg = 0x12345678u;
    int i;
    if (!d) return false;

    /* --- .rodata strings --- */
    rodata = d + ROD_OFF;
    {
        const char *msgs[] = {
            "SCALPEL demo binary - generated in-memory, safe to patch",
            "hello from helper",
            "https://scalpel.local/docs",
            "usage: open any ELF, PE or Mach-O file with Ctrl+O",
            "/usr/lib/libSystem.B.dylib",
            "patch_mode: type hex digits over a byte, Ctrl+S saves"
        };
        size_t at = 0;
        for (i = 0; i < 6; i++) { size_t n = strlen(msgs[i]) + 1; memcpy(rodata + at, msgs[i], n); at += n; }
    }
    /* --- .data: marker + LCG noise (entropy strip demo) --- */
    data_sec = d + DAT_OFF;
    memcpy(data_sec, "SCALPELDATA!", 12);
    for (i = 0; i < 256; i++) {
        lcg = lcg * 1664525u + 1013904223u;
        data_sec[12 + i] = (uint8_t)(lcg >> 24);
    }
    /* --- .text: hand-assembled x86-64 --- */
    code = d + TXT_OFF;
    code[p++] = 0x55;                                   /* push rbp */
    code[p++] = 0x48; code[p++] = 0x89; code[p++] = 0xE5; /* mov rbp, rsp */
    code[p++] = 0x48; code[p++] = 0x83; code[p++] = 0xEC; code[p++] = 0x20; /* sub rsp, 0x20 */
    lea_pos = p;
    code[p++] = 0x48; code[p++] = 0x8D; code[p++] = 0x35; p += 4; /* lea rsi, [rip+rel32] */
    {   /* patch lea rel32 -> ROD_VA */
        int32_t rel = (int32_t)((int64_t)ROD_VA - (int64_t)(TXT_VA + lea_pos + 7));
        pw32(code, lea_pos + 3, (uint32_t)rel);
    }
    code[p++] = 0xE8; call_patch = p; p += 4;           /* call helper (patched below) */
    code[p++] = 0x89; code[p++] = 0x45; code[p++] = 0xFC; /* mov [rbp-4], eax */
    code[p++] = 0x8B; code[p++] = 0x45; code[p++] = 0xFC; /* mov eax, [rbp-4] */
    code[p++] = 0x48; code[p++] = 0x83; code[p++] = 0xC4; code[p++] = 0x20; /* add rsp, 0x20 */
    code[p++] = 0x5D;                                   /* pop rbp */
    code[p++] = 0xC3;                                   /* ret */
    helper_pos = p;
    code[p++] = 0x55;                                   /* helper: push rbp */
    code[p++] = 0x48; code[p++] = 0x89; code[p++] = 0xE5;
    code[p++] = 0x89; code[p++] = 0x7D; code[p++] = 0xFC; /* mov [rbp-4], edi */
    code[p++] = 0x8B; code[p++] = 0x45; code[p++] = 0xFC; /* mov eax, [rbp-4] */
    code[p++] = 0x83; code[p++] = 0xC0; code[p++] = 0x2A; /* add eax, 0x2a */
    code[p++] = 0xB8; pw32(code, p, 0x2A); p += 4;       /* mov eax, 0x2a */
    code[p++] = 0x48; code[p++] = 0x31; code[p++] = 0xC0; /* xor rax, rax */
    code[p++] = 0x31; code[p++] = 0xC0;                   /* xor eax, eax */
    code[p++] = 0x5D; code[p++] = 0xC3;                   /* pop rbp; ret */
    code[p++] = 0xCC;                                     /* int3 */
    code[p++] = 0x90;                                     /* nop */
    code[p++] = 0x0F; code[p++] = 0x05;                   /* syscall */
    code[p++] = 0xF4;                                     /* hlt */
    {   /* patch call rel32 -> helper */
        int32_t rel = (int32_t)((int64_t)(TXT_VA + helper_pos) - (int64_t)(TXT_VA + call_patch + 4));
        pw32(code, call_patch, (uint32_t)rel);
    }
    for (; p < 0x200; p++) code[p] = 0xCC;               /* padding */

    /* --- string tables --- */
    d[STR_OFF] = 0;
    o_start = str_used;  str_used = strtab_put(d + STR_OFF, str_used, "_start");
    o_helper = str_used; str_used = strtab_put(d + STR_OFF, str_used, "helper");
    o_banner = str_used; str_used = strtab_put(d + STR_OFF, str_used, "msg_banner");
    o_marker = str_used; str_used = strtab_put(d + STR_OFF, str_used, "demo_marker");
    d[SHS_OFF] = 0;
    n_text = shs_used;    shs_used = strtab_put(d + SHS_OFF, shs_used, ".text");
    n_rodata = shs_used;  shs_used = strtab_put(d + SHS_OFF, shs_used, ".rodata");
    n_data = shs_used;    shs_used = strtab_put(d + SHS_OFF, shs_used, ".data");
    n_symtab = shs_used;  shs_used = strtab_put(d + SHS_OFF, shs_used, ".symtab");
    n_strtab = shs_used;  shs_used = strtab_put(d + SHS_OFF, shs_used, ".strtab");
    n_shstrtab = shs_used; shs_used = strtab_put(d + SHS_OFF, shs_used, ".shstrtab");

    /* --- symtab (5 x 24-byte Elf64_Sym) --- */
    {
        uint8_t *syms = d + SYM_OFF;
        /* [0] null already zero */
        pw32(syms, 24 + 0, (uint32_t)o_start);
        syms[24 + 4] = (uint8_t)((1 << 4) | 2);
        pw64(syms, 24 + 8, TXT_VA);
        pw64(syms, 24 + 16, helper_pos);
        pw32(syms, 48 + 0, (uint32_t)o_helper);
        syms[48 + 4] = (uint8_t)((1 << 4) | 2);
        pw64(syms, 48 + 8, TXT_VA + helper_pos);
        pw64(syms, 48 + 16, p - helper_pos > 0x200 ? 0x200 - helper_pos : 0x40);
        pw32(syms, 72 + 0, (uint32_t)o_banner);
        syms[72 + 4] = (uint8_t)((1 << 4) | 1);
        pw64(syms, 72 + 8, ROD_VA);
        pw64(syms, 72 + 16, 40);
        pw32(syms, 96 + 0, (uint32_t)o_marker);
        syms[96 + 4] = (uint8_t)((1 << 4) | 0);
        pw64(syms, 96 + 8, DAT_VA);
        pw64(syms, 96 + 16, 0);
    }

    /* --- ELF header --- */
    d[0] = 0x7F; d[1] = 'E'; d[2] = 'L'; d[3] = 'F';
    d[4] = 2; d[5] = 1; d[6] = 1;
    pw16(d, 16, 2);            /* ET_EXEC */
    pw16(d, 18, 62);           /* EM_X86_64 */
    pw32(d, 20, 1);
    pw64(d, 24, TXT_VA);       /* entry */
    pw64(d, 32, 64);           /* phoff */
    pw64(d, 40, SH_OFF);       /* shoff */
    pw16(d, 52, 64);
    pw16(d, 54, 56); pw16(d, 56, 2);
    pw16(d, 58, 64); pw16(d, 60, 7); pw16(d, 62, 6);
    /* --- program headers --- */
    pw32(d, 64 + 0, 1); pw32(d, 64 + 4, 4);
    pw64(d, 64 + 8, ROD_OFF); pw64(d, 64 + 16, ROD_VA); pw64(d, 64 + 24, ROD_VA);
    pw64(d, 64 + 32, 0x100); pw64(d, 64 + 40, 0x100); pw64(d, 64 + 48, 0x1000);
    pw32(d, 120 + 0, 1); pw32(d, 120 + 4, 5);
    pw64(d, 120 + 8, TXT_OFF); pw64(d, 120 + 16, TXT_VA); pw64(d, 120 + 24, TXT_VA);
    pw64(d, 120 + 32, 0x200); pw64(d, 120 + 40, 0x200); pw64(d, 120 + 48, 0x1000);
    /* --- section headers --- */
    {
        uint8_t *sh = d + SH_OFF;
        /* 1: .text */
        pw32(sh, 64 + 0, (uint32_t)n_text); pw32(sh, 64 + 4, 1); pw64(sh, 64 + 8, 6);
        pw64(sh, 64 + 16, TXT_VA); pw64(sh, 64 + 24, TXT_OFF); pw64(sh, 64 + 32, 0x200);
        pw64(sh, 64 + 48, 16);
        /* 2: .rodata */
        pw32(sh, 128 + 0, (uint32_t)n_rodata); pw32(sh, 128 + 4, 1); pw64(sh, 128 + 8, 2);
        pw64(sh, 128 + 16, ROD_VA); pw64(sh, 128 + 24, ROD_OFF); pw64(sh, 128 + 32, 0x100);
        /* 3: .data */
        pw32(sh, 192 + 0, (uint32_t)n_data); pw32(sh, 192 + 4, 1); pw64(sh, 192 + 8, 3);
        pw64(sh, 192 + 16, DAT_VA); pw64(sh, 192 + 24, DAT_OFF); pw64(sh, 192 + 32, 0x200);
        /* 4: .symtab */
        pw32(sh, 256 + 0, (uint32_t)n_symtab); pw32(sh, 256 + 4, 2);
        pw64(sh, 256 + 24, SYM_OFF); pw64(sh, 256 + 32, 5 * 24);
        pw32(sh, 256 + 40, 5); pw32(sh, 256 + 44, 1);
        pw64(sh, 256 + 48, 8); pw64(sh, 256 + 56, 24);
        /* 5: .strtab */
        pw32(sh, 320 + 0, (uint32_t)n_strtab); pw32(sh, 320 + 4, 3);
        pw64(sh, 320 + 24, STR_OFF); pw64(sh, 320 + 32, str_used);
        /* 6: .shstrtab */
        pw32(sh, 384 + 0, (uint32_t)n_shstrtab); pw32(sh, 384 + 4, 3);
        pw64(sh, 384 + 24, SHS_OFF); pw64(sh, 384 + 32, shs_used);
    }
    *out = d;
    *out_len = SH_OFF + 7 * 64;
    return true;
}
