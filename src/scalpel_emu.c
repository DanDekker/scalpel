/* scalpel_emu.c - Sandboxed first-party x86-64 & ARM64 dynamic micro-emulator.
   Executes decoded instructions against an isolated register file, virtual
   stack, virtual heap, and sparse copy-on-write image overlay. Never touches
   host OS state or BinaryFile bytes. Strict C99. */
#include "scalpel_emu.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#define EMU_SENTINEL_RET 0xdeadbeef0000ULL
#define EMU_OV_CAP       4096

typedef struct {
    uint64_t va;
    uint8_t  val;
} EmuOvByte;

typedef struct {
    const BinaryFile *bin;
    EmuResolveFn      resolve_fn;
    void             *resolve_ctx;
    bool              is_arm64;

    uint64_t xreg[16];     /* x86-64: rax,rcx,rdx,rbx,rsp,rbp,rsi,rdi,r8..r15 */
    uint64_t areg[32];     /* ARM64: x0..x30, sp(31) */
    uint64_t pc;
    bool     zf, sf, cf, of;

    uint8_t  stack[EMU_STACK_SIZE];
    uint8_t  stack_dirty[EMU_STACK_SIZE];
    uint8_t  heap[EMU_HEAP_SIZE];
    uint8_t  heap_dirty[EMU_HEAP_SIZE];
    uint32_t heap_bump;

    /* Sparse copy-on-write overlay for writes to mapped binary image memory */
    EmuOvByte ov[EMU_OV_CAP];
    int       nov;
} EmuCpu;

static bool ci_has(const char *hay, const char *needle) {
    size_t nl;
    if (!hay || !needle || !needle[0]) return false;
    nl = strlen(needle);
    for (; *hay; hay++) {
        size_t i = 0;
        while (i < nl && hay[i] && tolower((unsigned char)hay[i]) == tolower((unsigned char)needle[i]))
            i++;
        if (i == nl) return true;
    }
    return false;
}

/* ---------------- Sandboxed Memory Read/Write ---------------- */
static bool mem_rd8(const EmuCpu *c, uint64_t va, uint8_t *out) {
    int i;
    if (va >= EMU_STACK_BASE && va < EMU_STACK_BASE + EMU_STACK_SIZE) {
        *out = c->stack[va - EMU_STACK_BASE];
        return true;
    }
    if (va >= EMU_HEAP_BASE && va < EMU_HEAP_BASE + EMU_HEAP_SIZE) {
        *out = c->heap[va - EMU_HEAP_BASE];
        return true;
    }
    /* Check copy-on-write overlay first (latest write wins) */
    for (i = c->nov - 1; i >= 0; i--) {
        if (c->ov[i].va == va) { *out = c->ov[i].val; return true; }
    }
    {
        size_t off = 0;
        if (binary_va_to_off(c->bin, va, &off) && off < c->bin->len) {
            *out = c->bin->data[off];
            return true;
        }
    }
    *out = 0;
    return false;
}

static bool mem_wr8(EmuCpu *c, uint64_t va, uint8_t v, EmuTrace *tr) {
    int i;
    if (va >= EMU_STACK_BASE && va < EMU_STACK_BASE + EMU_STACK_SIZE) {
        size_t idx = (size_t)(va - EMU_STACK_BASE);
        c->stack[idx] = v;
        c->stack_dirty[idx] = 1;
        return true;
    }
    if (va >= EMU_HEAP_BASE && va < EMU_HEAP_BASE + EMU_HEAP_SIZE) {
        size_t idx = (size_t)(va - EMU_HEAP_BASE);
        c->heap[idx] = v;
        c->heap_dirty[idx] = 1;
        return true;
    }
    /* Write into copy-on-write overlay (never mutates c->bin->data!) */
    {
        size_t off = 0;
        if (binary_va_to_off(c->bin, va, &off)) {
            const BinSection *sec = binary_section_at_off(c->bin, off);
            if (sec && (sec->flags & BIN_SEC_EXEC)) tr->self_modified = true;
        }
    }
    for (i = c->nov - 1; i >= 0; i--) {
        if (c->ov[i].va == va) { c->ov[i].val = v; return true; }
    }
    if (c->nov < EMU_OV_CAP) {
        c->ov[c->nov].va = va;
        c->ov[c->nov].val = v;
        c->nov++;
        return true;
    }
    return false;
}

static uint64_t mem_rd(const EmuCpu *c, uint64_t va, int nbytes) {
    uint64_t v = 0;
    int i;
    for (i = 0; i < nbytes && i < 8; i++) {
        uint8_t b = 0;
        mem_rd8(c, va + (uint64_t)i, &b);
        v |= ((uint64_t)b << (i * 8));
    }
    return v;
}

static void mem_wr(EmuCpu *c, uint64_t va, uint64_t v, int nbytes, EmuTrace *tr) {
    int i;
    for (i = 0; i < nbytes && i < 8; i++)
        mem_wr8(c, va + (uint64_t)i, (uint8_t)((v >> (i * 8)) & 0xffu), tr);
}

static bool mem_read_cstr(const EmuCpu *c, uint64_t va, char *out, size_t cap) {
    size_t i = 0;
    if (!va || cap < 2) return false;
    while (i + 1 < cap) {
        uint8_t b = 0;
        if (!mem_rd8(c, va + i, &b)) break;
        if (b == 0) break;
        if (b < 32 || b >= 127) {
            if (i < 4) return false;
            break;
        }
        out[i++] = (char)b;
    }
    out[i] = '\0';
    return i >= 2;
}

static uint64_t heap_alloc(EmuCpu *c, uint64_t size) {
    uint32_t s = (size == 0 || size > 2048) ? 256u : (uint32_t)((size + 15u) & ~15u);
    uint64_t ptr;
    if (c->heap_bump + s > EMU_HEAP_SIZE) return 0;
    ptr = EMU_HEAP_BASE + c->heap_bump;
    c->heap_bump += s;
    return ptr;
}

/* ---------------- Register Parsers ---------------- */
static void trim_ws(char *s) {
    size_t n;
    char *p = s;
    while (*p && isspace((unsigned char)*p)) p++;
    if (p != s) memmove(s, p, strlen(p) + 1);
    n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) s[--n] = '\0';
}

/* x86-64 register parser -> index 0..15, width in bytes (1,2,4,8), high8 flag */
static int parse_x86_reg(const char *tok, int *width, bool *high8) {
    static const char *const R64[16] = {
        "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
        "r8","r9","r10","r11","r12","r13","r14","r15"
    };
    static const char *const R32[16] = {
        "eax","ecx","edx","ebx","esp","ebp","esi","edi",
        "r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d"
    };
    static const char *const R16[16] = {
        "ax","cx","dx","bx","sp","bp","si","di",
        "r8w","r9w","r10w","r11w","r12w","r13w","r14w","r15w"
    };
    static const char *const R8L[16] = {
        "al","cl","dl","bl","spl","bpl","sil","dil",
        "r8b","r9b","r10b","r11b","r12b","r13b","r14b","r15b"
    };
    static const char *const R8H[4] = { "ah","ch","dh","bh" };
    int i;
    *high8 = false;
    for (i = 0; i < 16; i++) {
        if (!strcmp(tok, R64[i])) { *width = 8; return i; }
        if (!strcmp(tok, R32[i])) { *width = 4; return i; }
        if (!strcmp(tok, R16[i])) { *width = 2; return i; }
        if (!strcmp(tok, R8L[i])) { *width = 1; return i; }
    }
    for (i = 0; i < 4; i++) {
        if (!strcmp(tok, R8H[i])) { *width = 1; *high8 = true; return i; }
    }
    return -1;
}

static uint64_t x86_get_reg(const EmuCpu *c, int r, int w, bool h8) {
    uint64_t v = c->xreg[r];
    if (h8) return (v >> 8) & 0xffu;
    if (w == 1) return v & 0xffu;
    if (w == 2) return v & 0xffffu;
    if (w == 4) return v & 0xffffffffu;
    return v;
}

static void x86_set_reg(EmuCpu *c, int r, int w, bool h8, uint64_t val) {
    if (h8) c->xreg[r] = (c->xreg[r] & ~0xff00ULL) | ((val & 0xffu) << 8);
    else if (w == 1) c->xreg[r] = (c->xreg[r] & ~0xffULL) | (val & 0xffu);
    else if (w == 2) c->xreg[r] = (c->xreg[r] & ~0xffffULL) | (val & 0xffffu);
    else if (w == 4) c->xreg[r] = val & 0xffffffffu; /* x86-64 zero-extends 32-bit writes! */
    else c->xreg[r] = val;
}

/* ARM64 register parser -> 0..30 (x0..x30/w0..w30), 31 (sp), 32 (xzr/wzr) */
static int parse_arm_reg(const char *tok, int *width) {
    if (!strcmp(tok, "sp")) { *width = 8; return 31; }
    if (!strcmp(tok, "wsp")) { *width = 4; return 31; }
    if (!strcmp(tok, "xzr")) { *width = 8; return 32; }
    if (!strcmp(tok, "wzr")) { *width = 4; return 32; }
    if (!strcmp(tok, "lr")) { *width = 8; return 30; }
    if (!strcmp(tok, "fp")) { *width = 8; return 29; }
    if ((tok[0] == 'x' || tok[0] == 'w') && isdigit((unsigned char)tok[1])) {
        char *end = NULL;
        unsigned long idx = strtoul(tok + 1, &end, 10);
        if (end && *end == '\0' && idx <= 30) {
            *width = (tok[0] == 'w') ? 4 : 8;
            return (int)idx;
        }
    }
    return -1;
}

static uint64_t arm_get_reg(const EmuCpu *c, int r, int w) {
    if (r == 32) return 0;
    if (r < 0 || r > 31) return 0;
    return (w == 4) ? (c->areg[r] & 0xffffffffu) : c->areg[r];
}

static void arm_set_reg(EmuCpu *c, int r, int w, uint64_t val) {
    if (r < 0 || r > 31) return; /* xzr ignores writes */
    c->areg[r] = (w == 4) ? (val & 0xffffffffu) : val;
}

static bool parse_imm(const char *s, uint64_t *out) {
    char *end = NULL;
    bool neg = false;
    uint64_t v;
    if (!s || !s[0]) return false;
    if (*s == '#') s++;
    if (*s == '-') { neg = true; s++; }
    else if (*s == '+') s++;
    if (!s[0]) return false;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
        v = (uint64_t)strtoull(s + 2, &end, 16);
    else
        v = (uint64_t)strtoull(s, &end, 10);
    if (!end || *end != '\0') return false;
    *out = neg ? (0ULL - v) : v;
    return true;
}

/* ---------------- x86-64 Operand Evaluation ---------------- */
static bool eval_x86_mem(const EmuCpu *c, const char *expr, uint64_t next_pc, uint64_t *out_addr) {
    const char *lb = strchr(expr, '[');
    const char *rb = lb ? strchr(lb, ']') : NULL;
    char inner[128];
    size_t len;
    const char *p;
    int64_t total = 0;
    if (!lb || !rb || rb <= lb + 1) return false;
    len = (size_t)(rb - lb - 1);
    if (len >= sizeof inner) len = sizeof inner - 1;
    memcpy(inner, lb + 1, len);
    inner[len] = '\0';

    p = inner;
    while (*p) {
        int sign = 1;
        char term[64];
        size_t ti = 0;
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p == '+') { sign = 1; p++; }
        else if (*p == '-') { sign = -1; p++; }
        while (*p && isspace((unsigned char)*p)) p++;
        while (*p && *p != '+' && *p != '-' && ti + 1 < sizeof term) term[ti++] = *p++;
        term[ti] = '\0';
        trim_ws(term);
        if (!term[0]) continue;

        /* Handle reg*scale */
        {
            char *star = strchr(term, '*');
            uint64_t scale = 1, val = 0;
            int w = 8; bool h8 = false; int r;
            if (star) {
                *star = '\0';
                trim_ws(term);
                parse_imm(star + 1, &scale);
            }
            if (!strcmp(term, "rip") || !strcmp(term, "eip")) {
                val = next_pc;
            } else if ((r = parse_x86_reg(term, &w, &h8)) >= 0) {
                val = x86_get_reg(c, r, w, h8);
            } else if (parse_imm(term, &val)) {
                /* immediate displacement */
            }
            total += sign * (int64_t)(val * scale);
        }
    }
    *out_addr = (uint64_t)total;
    return true;
}

static int x86_mem_width(const char *op, int def_w) {
    if (strstr(op, "byte")) return 1;
    if (strstr(op, "qword")) return 8;
    if (strstr(op, "dword")) return 4;
    if (strstr(op, "word")) return 2;
    return def_w;
}

static bool x86_read_op(const EmuCpu *c, const char *op, uint64_t next_pc, int def_w, uint64_t *out, int *out_w) {
    int r, w = def_w;
    bool h8 = false;
    uint64_t addr = 0;
    if ((r = parse_x86_reg(op, &w, &h8)) >= 0) {
        *out = x86_get_reg(c, r, w, h8);
        if (out_w) *out_w = w;
        return true;
    }
    if (strchr(op, '[')) {
        w = x86_mem_width(op, def_w);
        if (!eval_x86_mem(c, op, next_pc, &addr)) return false;
        *out = mem_rd(c, addr, w);
        if (out_w) *out_w = w;
        return true;
    }
    if (parse_imm(op, out)) {
        if (out_w) *out_w = def_w;
        return true;
    }
    return false;
}

static bool x86_write_op(EmuCpu *c, const char *op, uint64_t next_pc, int def_w, uint64_t val, EmuTrace *tr) {
    int r, w = def_w;
    bool h8 = false;
    uint64_t addr = 0;
    if ((r = parse_x86_reg(op, &w, &h8)) >= 0) {
        x86_set_reg(c, r, w, h8, val);
        return true;
    }
    if (strchr(op, '[')) {
        w = x86_mem_width(op, def_w);
        if (!eval_x86_mem(c, op, next_pc, &addr)) return false;
        mem_wr(c, addr, val, w, tr);
        return true;
    }
    return false;
}

static void update_flags(EmuCpu *c, uint64_t res, int w) {
    uint64_t mask = (w == 1) ? 0xffULL : (w == 2) ? 0xffffULL : (w == 4) ? 0xffffffffULL : ~0ULL;
    uint64_t sign = (w == 1) ? 0x80ULL : (w == 2) ? 0x8000ULL : (w == 4) ? 0x80000000ULL : (1ULL << 63);
    res &= mask;
    c->zf = (res == 0);
    c->sf = (res & sign) != 0;
}

/* ---------------- Sandboxed API / Syscall Interceptor ---------------- */
static void resolve_target_name(const EmuCpu *c, uint64_t va, char *out, size_t cap) {
    const BinSymbol *sym;
    out[0] = '\0';
    if (c->resolve_fn && c->resolve_fn(c->resolve_ctx, va, out, cap) && out[0]) return;
    sym = binary_symbol_at(c->bin, va);
    if (sym && sym->addr == va && sym->name[0]) {
        snprintf(out, cap, "%s", sym->name);
        return;
    }
    snprintf(out, cap, "sub_%llx", (unsigned long long)va);
}

static bool handle_api_or_syscall(EmuCpu *c, uint64_t call_va, uint64_t target_va,
                                  bool is_syscall, EmuTrace *tr) {
    EmuCallEvent ev;
    uint64_t a0, a1, a2, a3, ret = 0;
    bool handled_stub = false;
    memset(&ev, 0, sizeof ev);
    ev.call_va = call_va;
    ev.target_va = target_va;
    ev.is_syscall = is_syscall;

    if (c->is_arm64) {
        a0 = c->areg[0]; a1 = c->areg[1]; a2 = c->areg[2]; a3 = c->areg[3];
    } else if (c->bin->format == BIN_PE32 || c->bin->format == BIN_PE64) {
        /* Windows x64 ABI: rcx, rdx, r8, r9 */
        a0 = c->xreg[1]; a1 = c->xreg[2]; a2 = c->xreg[8]; a3 = c->xreg[9];
    } else {
        /* System V AMD64 ABI: rdi, rsi, rdx, rcx */
        a0 = c->xreg[7]; a1 = c->xreg[6]; a2 = c->xreg[2]; a3 = c->xreg[1];
    }
    ev.args[0] = a0; ev.args[1] = a1; ev.args[2] = a2; ev.args[3] = a3;

    if (is_syscall) {
        bool is_mac = (c->bin->format == BIN_MACHO32 || c->bin->format == BIN_MACHO64 || c->bin->format == BIN_FAT);
        uint64_t nr = c->is_arm64 ? (is_mac ? c->areg[16] : c->areg[8]) : c->xreg[0];
        snprintf(ev.target_name, sizeof ev.target_name, "syscall(%llu)", (unsigned long long)nr);
        tr->hit_syscall = true;
        handled_stub = true;
    } else {
        resolve_target_name(c, target_va, ev.target_name, sizeof ev.target_name);
    }

    /* Try dereferencing string arguments for forensic visibility */
    if (!mem_read_cstr(c, a0, ev.arg_str, sizeof ev.arg_str))
        mem_read_cstr(c, a1, ev.arg_str, sizeof ev.arg_str);

    /* Safe sandboxed stubs for common runtime / OS / anti-debug / lock APIs */
    if (!is_syscall) {
        const char *nm = ev.target_name;
        if (ci_has(nm, "IsDebuggerPresent") || ci_has(nm, "CheckRemoteDebuggerPresent") ||
            ci_has(nm, "ptrace")) {
            tr->hit_antidebug = true;
            ret = 0; /* bypass anti-debug inside sandbox so payload continues! */
            handled_stub = true;
        } else if (ci_has(nm, "malloc") || ci_has(nm, "calloc") || ci_has(nm, "VirtualAlloc") ||
                   ci_has(nm, "HeapAlloc") || ci_has(nm, "mmap")) {
            uint64_t sz = ci_has(nm, "VirtualAlloc") || ci_has(nm, "mmap") ? a1 : a0;
            ret = heap_alloc(c, sz);
            handled_stub = true;
        } else if (ci_has(nm, "strlen")) {
            uint64_t k = 0;
            uint8_t b = 0;
            while (k < 512 && mem_rd8(c, a0 + k, &b) && b != 0) k++;
            ret = k;
            handled_stub = true;
        } else if (ci_has(nm, "memcpy") || ci_has(nm, "memmove")) {
            uint64_t k, lim = a2 < 512 ? a2 : 512;
            for (k = 0; k < lim; k++) {
                uint8_t b = 0;
                mem_rd8(c, a1 + k, &b);
                mem_wr8(c, a0 + k, b, tr);
            }
            ret = a0;
            handled_stub = true;
        } else if (ci_has(nm, "strcpy") || ci_has(nm, "strncpy")) {
            uint64_t k = 0;
            while (k < 256) {
                uint8_t b = 0;
                mem_rd8(c, a1 + k, &b);
                mem_wr8(c, a0 + k, b, tr);
                if (b == 0) break;
                k++;
            }
            ret = a0;
            handled_stub = true;
        } else if (ci_has(nm, "memset")) {
            uint64_t k, lim = a2 < 512 ? a2 : 512;
            for (k = 0; k < lim; k++) mem_wr8(c, a0 + k, (uint8_t)(a1 & 0xffu), tr);
            ret = a0;
            handled_stub = true;
        } else if (ci_has(nm, "CreateMutex") || ci_has(nm, "OpenMutex") ||
                   ci_has(nm, "pthread_mutex") || ci_has(nm, "os_unfair_lock") ||
                   ci_has(nm, "EnterCriticalSection") || ci_has(nm, "LoadLibrary") ||
                   ci_has(nm, "GetProcAddress") || ci_has(nm, "dlopen") || ci_has(nm, "dlsym") ||
                   ci_has(nm, "socket") || ci_has(nm, "connect") || ci_has(nm, "Crypt") ||
                   ci_has(nm, "EVP_") || ci_has(nm, "printf") || ci_has(nm, "puts") ||
                   ci_has(nm, "write") || ci_has(nm, "fopen") || ci_has(nm, "open")) {
            ret = 1;
            handled_stub = true;
        } else {
            /* If target_va is NOT mapped executable code (import/PLT/external), stub it */
            size_t toff = 0;
            const BinSection *tsec = NULL;
            if (!binary_va_to_off(c->bin, target_va, &toff)) handled_stub = true;
            else {
                tsec = binary_section_at_off(c->bin, toff);
                if (!tsec || !(tsec->flags & BIN_SEC_EXEC)) handled_stub = true;
            }
            ret = 0;
        }
    }

    ev.ret_val = ret;
    if (tr->ncalls < EMU_MAX_CALLS) tr->calls[tr->ncalls++] = ev;
    if (handled_stub) {
        if (c->is_arm64) c->areg[0] = ret;
        else c->xreg[0] = ret;
    }
    return handled_stub;
}

/* ---------------- Post-Emulation Runtime Buffer Harvester ---------------- */
static void record_buf(EmuTrace *tr, uint64_t va, const uint8_t *bytes, int len, bool in_img) {
    int i, printable = 0, pi = 0, slen = 0;
    EmuDecodedBuf *b;
    if (len < 4 || tr->nbufs >= EMU_MAX_BUFS) return;
    for (i = 0; i < tr->nbufs; i++)
        if (tr->bufs[i].va == va) return;
    /* Trim trailing NUL padding so C strings ("SCALPEL!\0\0\0\0") count cleanly */
    slen = len;
    while (slen > 0 && bytes[slen - 1] == 0) slen--;
    for (i = 0; i < slen; i++) {
        if (bytes[i] >= 32 && bytes[i] < 127) printable++;
    }
    /* Capture either runtime strings (len >= 4, >= 75% printable) OR binary image
       modifications (runtime decryption/unpacking, len >= 8) */
    if ((slen < 4 || printable * 4 < slen * 3) && !(in_img && len >= 8)) return;
    b = &tr->bufs[tr->nbufs++];
    memset(b, 0, sizeof *b);
    b->va = va;
    b->len = (slen >= 4 && printable * 4 >= slen * 3) ? slen : len;
    b->is_string = (slen >= 4 && printable * 4 >= slen * 3);
    b->in_code_or_data = in_img;
    if (b->is_string) {
        for (i = 0; i < slen && pi + 1 < (int)sizeof b->preview; i++) {
            uint8_t ch = bytes[i];
            if (ch == 0) break;
            if (ch >= 32 && ch < 127) b->preview[pi++] = (char)ch;
        }
        b->preview[pi] = '\0';
        if (pi < 4) { tr->nbufs--; return; }
    } else {
        int m = len < 24 ? len : 24;
        for (i = 0; i < m && pi + 3 < (int)sizeof b->preview; i++)
            pi += snprintf(b->preview + pi, sizeof b->preview - (size_t)pi, "%02x ", bytes[i]);
        if (pi > 0 && b->preview[pi - 1] == ' ') b->preview[pi - 1] = '\0';
    }
}

static void harvest_region(EmuTrace *tr, uint64_t base, const uint8_t *mem,
                           const uint8_t *dirty, size_t size) {
    size_t i = 0;
    while (i < size && tr->nbufs < EMU_MAX_BUFS) {
        if (!dirty[i]) { i++; continue; }
        {
            size_t start = i;
            /* Allow 1-byte gaps for NUL terminators or alignment? No, keep contiguous */
            while (i < size && dirty[i] && i - start < 256) i++;
            if (i - start >= 4) {
                /* Skip pure stack return addresses (8-byte pointers) unless printable */
                record_buf(tr, base + start, mem + start, (int)(i - start), false);
            }
        }
    }
}

static int cmp_ov_va(const void *pa, const void *pb) {
    const EmuOvByte *a = (const EmuOvByte *)pa, *b = (const EmuOvByte *)pb;
    return (a->va > b->va) - (a->va < b->va);
}

static void harvest_overlay(EmuCpu *c, EmuTrace *tr) {
    int i = 0;
    if (c->nov < 4) return;
    qsort(c->ov, (size_t)c->nov, sizeof(EmuOvByte), cmp_ov_va);
    while (i < c->nov && tr->nbufs < EMU_MAX_BUFS) {
        uint8_t tmp[256];
        int len = 0;
        uint64_t start_va = c->ov[i].va;
        while (i < c->nov && len < 256 && c->ov[i].va == start_va + (uint64_t)len) {
            tmp[len++] = c->ov[i].val;
            i++;
        }
        if (len >= 4) record_buf(tr, start_va, tmp, len, true);
    }
}

/* ---------------- Step: x86-64 Instruction ---------------- */
static void split_ops(const char *ops_in, char *o1, size_t c1, char *o2, size_t c2, char *o3, size_t c3) {
    const char *p = ops_in;
    int depth = 0, part = 0;
    size_t i1 = 0, i2 = 0, i3 = 0;
    o1[0] = o2[0] = o3[0] = '\0';
    while (*p && *p != ';') { /* stop before inline disasm comments like "; =42" */
        if (*p == '[') depth++;
        else if (*p == ']' && depth > 0) depth--;
        if (*p == ',' && depth == 0 && part < 2) { part++; p++; continue; }
        if (part == 0 && i1 + 1 < c1) o1[i1++] = *p;
        else if (part == 1 && i2 + 1 < c2) o2[i2++] = *p;
        else if (part == 2 && i3 + 1 < c3) o3[i3++] = *p;
        p++;
    }
    o1[i1] = o2[i2] = o3[i3] = '\0';
    trim_ws(o1); trim_ws(o2); trim_ws(o3);
}

static bool step_x86(EmuCpu *c, const Insn *ins, EmuTrace *tr, int *call_depth) {
    char mn[32], ops[128], o1[80], o2[80], o3[64];
    const char *p = ins->text, *sp;
    uint64_t next_pc = c->pc + (uint64_t)(ins->len > 0 ? ins->len : 1);
    uint64_t v1 = 0, v2 = 0, res = 0;
    int w1 = 8, w2 = 8;

    while (*p == ' ') p++;
    /* Skip prefixes like lock/rep/repne */
    if (!strncmp(p, "lock ", 5)) p += 5;
    else if (!strncmp(p, "rep ", 4)) p += 4;
    else if (!strncmp(p, "repne ", 6)) p += 6;
    sp = strchr(p, ' ');
    if (sp) {
        size_t ml = (size_t)(sp - p);
        if (ml >= sizeof mn) ml = sizeof mn - 1;
        memcpy(mn, p, ml); mn[ml] = '\0';
        snprintf(ops, sizeof ops, "%s", sp + 1);
    } else {
        snprintf(mn, sizeof mn, "%s", p);
        ops[0] = '\0';
    }
    split_ops(ops, o1, sizeof o1, o2, sizeof o2, o3, sizeof o3);

    if (!strcmp(mn, "nop") || !strcmp(mn, "endbr64") || !strcmp(mn, "pause")) {
        c->pc = next_pc;
        return true;
    }
    if (!strcmp(mn, "rdtsc") || !strcmp(mn, "cpuid")) {
        tr->hit_antidebug = true;
        c->xreg[0] = 0x12345678ULL;
        c->xreg[2] = 0;
        c->pc = next_pc;
        return true;
    }
    if (!strcmp(mn, "syscall") || !strcmp(mn, "int")) {
        handle_api_or_syscall(c, c->pc, 0, true, tr);
        c->pc = next_pc;
        return true;
    }
    if (!strcmp(mn, "ret") || !strcmp(mn, "retn")) {
        uint64_t ret_va = mem_rd(c, c->xreg[4], 8);
        c->xreg[4] += 8;
        if (ret_va == EMU_SENTINEL_RET || *call_depth <= 0) {
            tr->ret_val = c->xreg[0];
            snprintf(tr->stop_reason, sizeof tr->stop_reason, "returned (rax=0x%llx)",
                     (unsigned long long)c->xreg[0]);
            return false;
        }
        (*call_depth)--;
        c->pc = ret_va;
        return true;
    }
    if (!strcmp(mn, "push")) {
        if (x86_read_op(c, o1, next_pc, 8, &v1, &w1)) {
            c->xreg[4] -= 8;
            mem_wr(c, c->xreg[4], v1, 8, tr);
        }
        c->pc = next_pc;
        return true;
    }
    if (!strcmp(mn, "pop")) {
        v1 = mem_rd(c, c->xreg[4], 8);
        c->xreg[4] += 8;
        x86_write_op(c, o1, next_pc, 8, v1, tr);
        c->pc = next_pc;
        return true;
    }
    if (!strcmp(mn, "lea")) {
        uint64_t ea = 0;
        if (eval_x86_mem(c, o2, next_pc, &ea))
            x86_write_op(c, o1, next_pc, 8, ea, tr);
        c->pc = next_pc;
        return true;
    }
    if (!strcmp(mn, "mov") || !strcmp(mn, "movabs") || !strcmp(mn, "movzx") || !strcmp(mn, "movsx") || !strcmp(mn, "movsxd")) {
        int dst_r, dst_w = 8; bool dh8 = false;
        dst_r = parse_x86_reg(o1, &dst_w, &dh8);
        if (dst_r < 0) {
            /* Infer exact memory store width from x86 opcode or source register */
            int src_w = 8; bool sh8 = false;
            if (parse_x86_reg(o2, &src_w, &sh8) >= 0) dst_w = src_w;
            else if (ins->len > 0) {
                int bi = 0;
                bool has66 = false, has_rexw = false;
                uint8_t opb = 0;
                while (bi < ins->len && mem_rd8(c, c->pc + (uint64_t)bi, &opb) &&
                       (opb == 0x66 || (opb >= 0x40 && opb <= 0x4f))) {
                    if (opb == 0x66) has66 = true;
                    if ((opb & 0xf8) == 0x48) has_rexw = true;
                    bi++;
                }
                if (bi < ins->len && mem_rd8(c, c->pc + (uint64_t)bi, &opb) && opb == 0xC6) dst_w = 1;
                else if (bi < ins->len && mem_rd8(c, c->pc + (uint64_t)bi, &opb) && opb == 0xC7) dst_w = has_rexw ? 8 : (has66 ? 2 : 4);
                else dst_w = x86_mem_width(o1, 4);
            } else {
                dst_w = x86_mem_width(o1, 8);
            }
        }
        if (x86_read_op(c, o2, next_pc, dst_w, &v2, &w2)) {
            if ((!strcmp(mn, "movsx") || !strcmp(mn, "movsxd")) && w2 < 8) {
                if (w2 == 1) v2 = (uint64_t)(int64_t)(int8_t)v2;
                else if (w2 == 2) v2 = (uint64_t)(int64_t)(int16_t)v2;
                else if (w2 == 4) v2 = (uint64_t)(int64_t)(int32_t)v2;
            }
            x86_write_op(c, o1, next_pc, dst_w, v2, tr);
        }
        c->pc = next_pc;
        return true;
    }
    if (!strcmp(mn, "xor") || !strcmp(mn, "add") || !strcmp(mn, "sub") ||
        !strcmp(mn, "and") || !strcmp(mn, "or") || !strcmp(mn, "shl") ||
        !strcmp(mn, "shr") || !strcmp(mn, "sar") || !strcmp(mn, "rol") || !strcmp(mn, "ror")) {
        if (x86_read_op(c, o1, next_pc, 8, &v1, &w1) && x86_read_op(c, o2, next_pc, w1, &v2, &w2)) {
            unsigned bits = (unsigned)(w1 * 8);
            if (!strcmp(mn, "xor")) res = v1 ^ v2;
            else if (!strcmp(mn, "add")) { res = v1 + v2; c->cf = (res < v1); }
            else if (!strcmp(mn, "sub")) { res = v1 - v2; c->cf = (v1 < v2); }
            else if (!strcmp(mn, "and")) res = v1 & v2;
            else if (!strcmp(mn, "or"))  res = v1 | v2;
            else if (!strcmp(mn, "shl")) res = v1 << (v2 & 63u);
            else if (!strcmp(mn, "shr")) res = v1 >> (v2 & 63u);
            else if (!strcmp(mn, "sar")) res = (uint64_t)((int64_t)v1 >> (v2 & 63u));
            else if (!strcmp(mn, "rol")) {
                unsigned sh = (unsigned)(v2 & (bits - 1u));
                res = sh ? ((v1 << sh) | (v1 >> (bits - sh))) : v1;
            } else {
                unsigned sh = (unsigned)(v2 & (bits - 1u));
                res = sh ? ((v1 >> sh) | (v1 << (bits - sh))) : v1;
            }
            x86_write_op(c, o1, next_pc, w1, res, tr);
            update_flags(c, res, w1);
        }
        c->pc = next_pc;
        return true;
    }
    if (!strcmp(mn, "inc") || !strcmp(mn, "dec") || !strcmp(mn, "neg") || !strcmp(mn, "not")) {
        if (x86_read_op(c, o1, next_pc, 8, &v1, &w1)) {
            if (!strcmp(mn, "inc")) res = v1 + 1;
            else if (!strcmp(mn, "dec")) res = v1 - 1;
            else if (!strcmp(mn, "neg")) res = 0ULL - v1;
            else res = ~v1;
            x86_write_op(c, o1, next_pc, w1, res, tr);
            if (strcmp(mn, "not") != 0) update_flags(c, res, w1);
        }
        c->pc = next_pc;
        return true;
    }
    if (!strcmp(mn, "imul")) {
        if (o3[0] && x86_read_op(c, o2, next_pc, 8, &v1, &w1) && x86_read_op(c, o3, next_pc, w1, &v2, &w2)) {
            res = (uint64_t)((int64_t)v1 * (int64_t)v2);
            x86_write_op(c, o1, next_pc, w1, res, tr);
        } else if (o2[0] && x86_read_op(c, o1, next_pc, 8, &v1, &w1) && x86_read_op(c, o2, next_pc, w1, &v2, &w2)) {
            res = (uint64_t)((int64_t)v1 * (int64_t)v2);
            x86_write_op(c, o1, next_pc, w1, res, tr);
        }
        c->pc = next_pc;
        return true;
    }
    if (!strcmp(mn, "cmp")) {
        if (x86_read_op(c, o1, next_pc, 8, &v1, &w1) && x86_read_op(c, o2, next_pc, w1, &v2, &w2)) {
            res = v1 - v2;
            c->cf = (v1 < v2);
            c->of = (((v1 ^ v2) & (v1 ^ res)) >> (w1 * 8 - 1)) & 1u;
            update_flags(c, res, w1);
        }
        c->pc = next_pc;
        return true;
    }
    if (!strcmp(mn, "test")) {
        if (x86_read_op(c, o1, next_pc, 8, &v1, &w1) && x86_read_op(c, o2, next_pc, w1, &v2, &w2)) {
            c->cf = c->of = false;
            update_flags(c, v1 & v2, w1);
        }
        c->pc = next_pc;
        return true;
    }
    if (!strcmp(mn, "call")) {
        uint64_t tgt = ins->has_target ? ins->target : 0;
        bool indirect = !ins->has_target;
        if (indirect) x86_read_op(c, o1, next_pc, 8, &tgt, &w1);
        if (indirect && tgt && tr->nindirects < EMU_MAX_INDIRECTS) {
            tr->indirects[tr->nindirects].from_va = c->pc;
            tr->indirects[tr->nindirects].to_va = tgt;
            tr->indirects[tr->nindirects].is_call = true;
            tr->nindirects++;
        }
        if (!tgt || handle_api_or_syscall(c, c->pc, tgt, false, tr) || *call_depth >= 3) {
            c->pc = next_pc;
            return true;
        }
        /* Enter local internal callee up to depth 3 */
        c->xreg[4] -= 8;
        mem_wr(c, c->xreg[4], next_pc, 8, tr);
        (*call_depth)++;
        c->pc = tgt;
        return true;
    }
    if (!strcmp(mn, "jmp")) {
        uint64_t tgt = ins->has_target ? ins->target : 0;
        bool indirect = !ins->has_target;
        if (indirect) x86_read_op(c, o1, next_pc, 8, &tgt, &w1);
        if (indirect && tgt && tr->nindirects < EMU_MAX_INDIRECTS) {
            tr->indirects[tr->nindirects].from_va = c->pc;
            tr->indirects[tr->nindirects].to_va = tgt;
            tr->indirects[tr->nindirects].is_call = false;
            tr->nindirects++;
        }
        if (tgt) c->pc = tgt;
        else { snprintf(tr->stop_reason, sizeof tr->stop_reason, "unresolved indirect jmp"); return false; }
        return true;
    }
    /* Conditional jumps */
    if (mn[0] == 'j' && ins->has_target) {
        bool take = false;
        if (!strcmp(mn, "je") || !strcmp(mn, "jz")) take = c->zf;
        else if (!strcmp(mn, "jne") || !strcmp(mn, "jnz")) take = !c->zf;
        else if (!strcmp(mn, "jl") || !strcmp(mn, "jnge")) take = (c->sf != c->of);
        else if (!strcmp(mn, "jge") || !strcmp(mn, "jnl")) take = (c->sf == c->of);
        else if (!strcmp(mn, "jle") || !strcmp(mn, "jng")) take = c->zf || (c->sf != c->of);
        else if (!strcmp(mn, "jg") || !strcmp(mn, "jnle")) take = !c->zf && (c->sf == c->of);
        else if (!strcmp(mn, "jb") || !strcmp(mn, "jc") || !strcmp(mn, "jnae")) take = c->cf;
        else if (!strcmp(mn, "jae") || !strcmp(mn, "jnc") || !strcmp(mn, "jnb")) take = !c->cf;
        else if (!strcmp(mn, "jbe") || !strcmp(mn, "jna")) take = c->cf || c->zf;
        else if (!strcmp(mn, "ja") || !strcmp(mn, "jnbe")) take = !c->cf && !c->zf;
        else if (!strcmp(mn, "js")) take = c->sf;
        else if (!strcmp(mn, "jns")) take = !c->sf;
        c->pc = take ? ins->target : next_pc;
        return true;
    }

    c->pc = next_pc;
    return true;
}

/* ---------------- Step: ARM64 Instruction ---------------- */
static bool eval_arm_mem(const EmuCpu *c, const char *op, uint64_t *out_addr) {
    const char *lb = strchr(op, '[');
    const char *rb = lb ? strchr(lb, ']') : NULL;
    char inner[96], p1[48], p2[48], p3[32];
    int r1, r2, w1 = 8, w2 = 8;
    uint64_t base = 0, disp = 0;
    size_t len;
    if (!lb || !rb || rb <= lb + 1) return false;
    len = (size_t)(rb - lb - 1);
    if (len >= sizeof inner) len = sizeof inner - 1;
    memcpy(inner, lb + 1, len); inner[len] = '\0';
    split_ops(inner, p1, sizeof p1, p2, sizeof p2, p3, sizeof p3);
    r1 = parse_arm_reg(p1, &w1);
    if (r1 < 0) return false;
    base = arm_get_reg(c, r1, 8);
    if (p2[0]) {
        if ((r2 = parse_arm_reg(p2, &w2)) >= 0) disp = arm_get_reg(c, r2, w2);
        else parse_imm(p2, &disp);
    }
    *out_addr = base + disp;
    return true;
}

static bool arm_read_val(const EmuCpu *c, const char *op, uint64_t *out) {
    int w = 8, r = parse_arm_reg(op, &w);
    if (r >= 0) { *out = arm_get_reg(c, r, w); return true; }
    return parse_imm(op, out);
}

static bool step_arm64(EmuCpu *c, const Insn *ins, EmuTrace *tr, int *call_depth) {
    char mn[32], ops[128], o1[64], o2[64], o3[64];
    const char *p = ins->text, *sp;
    uint64_t next_pc = c->pc + 4;
    uint64_t v1 = 0, v2 = 0, res = 0, addr = 0;
    int r1 = -1, w1 = 8;

    while (*p == ' ') p++;
    sp = strchr(p, ' ');
    if (sp) {
        size_t ml = (size_t)(sp - p);
        if (ml >= sizeof mn) ml = sizeof mn - 1;
        memcpy(mn, p, ml); mn[ml] = '\0';
        snprintf(ops, sizeof ops, "%s", sp + 1);
    } else {
        snprintf(mn, sizeof mn, "%s", p);
        ops[0] = '\0';
    }
    split_ops(ops, o1, sizeof o1, o2, sizeof o2, o3, sizeof o3);

    if (!strcmp(mn, "nop") || !strcmp(mn, "hint")) { c->pc = next_pc; return true; }
    if (!strcmp(mn, "svc")) {
        handle_api_or_syscall(c, c->pc, 0, true, tr);
        c->pc = next_pc;
        return true;
    }
    if (!strcmp(mn, "ret")) {
        uint64_t lr = c->areg[30];
        if (lr == EMU_SENTINEL_RET || *call_depth <= 0) {
            tr->ret_val = c->areg[0];
            snprintf(tr->stop_reason, sizeof tr->stop_reason, "returned (x0=0x%llx)",
                     (unsigned long long)c->areg[0]);
            return false;
        }
        (*call_depth)--;
        c->pc = lr;
        return true;
    }
    if (!strcmp(mn, "mov") || !strcmp(mn, "movz")) {
        r1 = parse_arm_reg(o1, &w1);
        if (r1 >= 0 && arm_read_val(c, o2, &v1)) arm_set_reg(c, r1, w1, v1);
        c->pc = next_pc;
        return true;
    }
    if (!strcmp(mn, "adr") || !strcmp(mn, "adrp")) {
        r1 = parse_arm_reg(o1, &w1);
        if (r1 >= 0 && parse_imm(o2, &v1)) arm_set_reg(c, r1, 8, v1);
        c->pc = next_pc;
        return true;
    }
    if (!strcmp(mn, "add") || !strcmp(mn, "sub") || !strcmp(mn, "adds") || !strcmp(mn, "subs") ||
        !strcmp(mn, "eor") || !strcmp(mn, "and") || !strcmp(mn, "orr") ||
        !strcmp(mn, "lsl") || !strcmp(mn, "lsr") || !strcmp(mn, "asr")) {
        r1 = parse_arm_reg(o1, &w1);
        if (r1 >= 0 && arm_read_val(c, o2, &v1) && arm_read_val(c, o3, &v2)) {
            if (!strncmp(mn, "add", 3)) res = v1 + v2;
            else if (!strncmp(mn, "sub", 3)) { res = v1 - v2; c->cf = (v1 >= v2); }
            else if (!strcmp(mn, "eor")) res = v1 ^ v2;
            else if (!strcmp(mn, "and")) res = v1 & v2;
            else if (!strcmp(mn, "orr")) res = v1 | v2;
            else if (!strcmp(mn, "lsl")) res = v1 << (v2 & 63u);
            else if (!strcmp(mn, "lsr")) res = v1 >> (v2 & 63u);
            else res = (uint64_t)((int64_t)v1 >> (v2 & 63u));
            arm_set_reg(c, r1, w1, res);
            if (!strcmp(mn, "adds") || !strcmp(mn, "subs")) update_flags(c, res, w1);
        }
        c->pc = next_pc;
        return true;
    }
    if (!strcmp(mn, "cmp") || !strcmp(mn, "tst")) {
        int dw = 8;
        parse_arm_reg(o1, &dw);
        if (arm_read_val(c, o1, &v1) && arm_read_val(c, o2, &v2)) {
            if (!strcmp(mn, "cmp")) {
                res = v1 - v2;
                c->cf = (v1 >= v2);
                c->of = (((v1 ^ v2) & (v1 ^ res)) >> (dw * 8 - 1)) & 1u;
                update_flags(c, res, dw);
            } else {
                update_flags(c, v1 & v2, dw);
            }
        }
        c->pc = next_pc;
        return true;
    }
    if (!strcmp(mn, "ldr") || !strcmp(mn, "ldrb") || !strcmp(mn, "ldrh")) {
        r1 = parse_arm_reg(o1, &w1);
        if (r1 >= 0 && eval_arm_mem(c, o2, &addr)) {
            int bw = !strcmp(mn, "ldrb") ? 1 : !strcmp(mn, "ldrh") ? 2 : w1;
            arm_set_reg(c, r1, w1, mem_rd(c, addr, bw));
        }
        c->pc = next_pc;
        return true;
    }
    if (!strcmp(mn, "str") || !strcmp(mn, "strb") || !strcmp(mn, "strh")) {
        r1 = parse_arm_reg(o1, &w1);
        if (r1 >= 0 && eval_arm_mem(c, o2, &addr)) {
            int bw = !strcmp(mn, "strb") ? 1 : !strcmp(mn, "strh") ? 2 : w1;
            mem_wr(c, addr, arm_get_reg(c, r1, w1), bw, tr);
        }
        c->pc = next_pc;
        return true;
    }
    if (!strcmp(mn, "stp") || !strcmp(mn, "ldp")) {
        int r2, w2 = 8;
        r1 = parse_arm_reg(o1, &w1);
        r2 = parse_arm_reg(o2, &w2);
        if (r1 >= 0 && r2 >= 0 && eval_arm_mem(c, o3, &addr)) {
            if (!strcmp(mn, "stp")) {
                mem_wr(c, addr, arm_get_reg(c, r1, w1), w1, tr);
                mem_wr(c, addr + (uint64_t)w1, arm_get_reg(c, r2, w2), w2, tr);
            } else {
                arm_set_reg(c, r1, w1, mem_rd(c, addr, w1));
                arm_set_reg(c, r2, w2, mem_rd(c, addr + (uint64_t)w1, w2));
            }
        }
        c->pc = next_pc;
        return true;
    }
    if (!strcmp(mn, "bl") || !strcmp(mn, "blr")) {
        uint64_t tgt = ins->has_target ? ins->target : 0;
        bool indirect = !strcmp(mn, "blr");
        if (indirect) arm_read_val(c, o1, &tgt);
        if (indirect && tgt && tr->nindirects < EMU_MAX_INDIRECTS) {
            tr->indirects[tr->nindirects].from_va = c->pc;
            tr->indirects[tr->nindirects].to_va = tgt;
            tr->indirects[tr->nindirects].is_call = true;
            tr->nindirects++;
        }
        if (!tgt || handle_api_or_syscall(c, c->pc, tgt, false, tr) || *call_depth >= 3) {
            c->pc = next_pc;
            return true;
        }
        c->areg[30] = next_pc;
        (*call_depth)++;
        c->pc = tgt;
        return true;
    }
    if (!strcmp(mn, "b") || !strcmp(mn, "br")) {
        uint64_t tgt = ins->has_target ? ins->target : 0;
        if (!strcmp(mn, "br")) {
            arm_read_val(c, o1, &tgt);
            if (tgt && tr->nindirects < EMU_MAX_INDIRECTS) {
                tr->indirects[tr->nindirects].from_va = c->pc;
                tr->indirects[tr->nindirects].to_va = tgt;
                tr->indirects[tr->nindirects].is_call = false;
                tr->nindirects++;
            }
        }
        if (tgt) c->pc = tgt;
        else { snprintf(tr->stop_reason, sizeof tr->stop_reason, "unresolved br"); return false; }
        return true;
    }
    if ((!strcmp(mn, "cbz") || !strcmp(mn, "cbnz")) && ins->has_target) {
        if (arm_read_val(c, o1, &v1)) {
            bool take = !strcmp(mn, "cbz") ? (v1 == 0) : (v1 != 0);
            c->pc = take ? ins->target : next_pc;
            return true;
        }
    }
    if (!strncmp(mn, "b.", 2) && ins->has_target) {
        const char *cc = mn + 2;
        bool take = false;
        if (!strcmp(cc, "eq")) take = c->zf;
        else if (!strcmp(cc, "ne")) take = !c->zf;
        else if (!strcmp(cc, "lt")) take = (c->sf != c->of);
        else if (!strcmp(cc, "ge")) take = (c->sf == c->of);
        else if (!strcmp(cc, "le")) take = c->zf || (c->sf != c->of);
        else if (!strcmp(cc, "gt")) take = !c->zf && (c->sf == c->of);
        else if (!strcmp(cc, "lo") || !strcmp(cc, "cc")) take = !c->cf;
        else if (!strcmp(cc, "hs") || !strcmp(cc, "cs")) take = c->cf;
        else if (!strcmp(cc, "hi")) take = c->cf && !c->zf;
        else if (!strcmp(cc, "ls")) take = !c->cf || c->zf;
        c->pc = take ? ins->target : next_pc;
        return true;
    }

    c->pc = next_pc;
    return true;
}

/* ---------------- Public Entry Point ---------------- */
bool emu_run(const BinaryFile *bin, uint64_t start_va, int max_steps,
             const uint64_t *initial_args,
             EmuResolveFn resolve_fn, void *resolve_ctx,
             EmuTrace *out) {
    EmuCpu *c;
    int step, call_depth = 0;
    size_t off = 0;
    if (!bin || !bin->data || !out || !start_va) return false;
    memset(out, 0, sizeof *out);
    out->start_va = start_va;
    if (max_steps < 1) max_steps = 128;
    if (max_steps > 2048) max_steps = 2048;
    if (bin->arch != ARCH_X86_64 && bin->arch != ARCH_X86 && bin->arch != ARCH_ARM64) {
        snprintf(out->stop_reason, sizeof out->stop_reason, "unsupported arch (%s)", binary_arch_name(bin->arch));
        return false;
    }
    if (!binary_va_to_off(bin, start_va, &off)) {
        snprintf(out->stop_reason, sizeof out->stop_reason, "start VA 0x%llx not mapped", (unsigned long long)start_va);
        return false;
    }

    c = (EmuCpu *)calloc(1, sizeof(EmuCpu));
    if (!c) return false;
    c->bin = bin;
    c->resolve_fn = resolve_fn;
    c->resolve_ctx = resolve_ctx;
    c->is_arm64 = (bin->arch == ARCH_ARM64);
    c->pc = start_va;

    if (c->is_arm64) {
        c->areg[31] = EMU_STACK_BASE + EMU_STACK_SIZE - 0x400; /* sp */
        c->areg[29] = c->areg[31]; /* fp */
        c->areg[30] = EMU_SENTINEL_RET; /* lr */
        if (initial_args) {
            c->areg[0] = initial_args[0]; c->areg[1] = initial_args[1];
            c->areg[2] = initial_args[2]; c->areg[3] = initial_args[3];
        }
    } else {
        uint64_t sp = EMU_STACK_BASE + EMU_STACK_SIZE - 0x400;
        c->xreg[4] = sp; /* rsp */
        c->xreg[5] = sp; /* rbp */
        mem_wr(c, sp, EMU_SENTINEL_RET, 8, out);
        if (initial_args) {
            if (bin->format == BIN_PE32 || bin->format == BIN_PE64) {
                c->xreg[1] = initial_args[0]; c->xreg[2] = initial_args[1];
                c->xreg[8] = initial_args[2]; c->xreg[9] = initial_args[3];
            } else {
                c->xreg[7] = initial_args[0]; c->xreg[6] = initial_args[1];
                c->xreg[2] = initial_args[2]; c->xreg[1] = initial_args[3];
            }
        }
    }

    snprintf(out->stop_reason, sizeof out->stop_reason, "step budget reached (%d)", max_steps);
    for (step = 0; step < max_steps; step++) {
        Insn ins;
        size_t coff = 0;
        if (!binary_va_to_off(bin, c->pc, &coff) || coff >= bin->len) {
            snprintf(out->stop_reason, sizeof out->stop_reason, "unmapped PC 0x%llx", (unsigned long long)c->pc);
            break;
        }
        if (disasm_at(bin, coff, c->pc, &ins) < 1) {
            snprintf(out->stop_reason, sizeof out->stop_reason, "decode stop at 0x%llx", (unsigned long long)c->pc);
            break;
        }
        out->steps_executed++;
        if (c->is_arm64) {
            if (!step_arm64(c, &ins, out, &call_depth)) break;
        } else {
            if (!step_x86(c, &ins, out, &call_depth)) break;
        }
    }
    out->final_pc = c->pc;
    if (!out->ret_val) out->ret_val = c->is_arm64 ? c->areg[0] : c->xreg[0];

    /* Harvest runtime-created strings & decrypted memory buffers */
    harvest_overlay(c, out);
    harvest_region(out, EMU_STACK_BASE, c->stack, c->stack_dirty, EMU_STACK_SIZE);
    harvest_region(out, EMU_HEAP_BASE, c->heap, c->heap_dirty, EMU_HEAP_SIZE);

    free(c);
    return true;
}
