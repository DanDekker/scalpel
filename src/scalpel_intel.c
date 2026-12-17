/* scalpel_intel.c - Reverse-engineering intelligence engine:
   function profiling, capability tagging, binary triage, call graphs,
   and structured C-like pseudocode lifting for x86-64 and ARM64.
   First-party C99, zero external dependencies. */
#include "scalpel_intel.h"
#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------------- string & symbol helpers ---------------- */
static bool ci_contains(const char *hay, const char *needle) {
    size_t i, j, nl;
    if (!hay || !needle || !needle[0]) return false;
    nl = strlen(needle);
    for (i = 0; hay[i]; i++) {
        for (j = 0; j < nl && hay[i + j]; j++)
            if (tolower((unsigned char)hay[i + j]) != tolower((unsigned char)needle[j])) break;
        if (j == nl) return true;
    }
    return false;
}

static const BinFunction *find_func_containing(const IntelCtx *ctx, uint64_t va) {
    int lo = 0, hi, ans = -1;
    if (!ctx || !ctx->funcs || ctx->nfuncs <= 0) return NULL;
    hi = ctx->nfuncs - 1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (ctx->funcs[mid].addr <= va) { ans = mid; lo = mid + 1; }
        else hi = mid - 1;
    }
    if (ans < 0) return NULL;
    if (va == ctx->funcs[ans].addr) return &ctx->funcs[ans];
    if (ctx->funcs[ans].size && va - ctx->funcs[ans].addr < ctx->funcs[ans].size)
        return &ctx->funcs[ans];
    return NULL;
}

void intel_resolve_name(const IntelCtx *ctx, uint64_t va, char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!ctx) { snprintf(out, cap, "0x%llx", (unsigned long long)va); return; }
    if (ctx->resolve_name && ctx->resolve_name(ctx->user_ctx, va, out, cap) && out[0])
        return;
    if (ctx->bin) {
        const BinSymbol *sym = binary_symbol_at(ctx->bin, va);
        if (sym && sym->defined && sym->addr == va && sym->name[0]) {
            snprintf(out, cap, "%s", sym->name);
            return;
        }
    }
    if (ctx->funcs && ctx->nfuncs > 0) {
        const BinFunction *fn = find_func_containing(ctx, va);
        if (fn && fn->addr == va && fn->name[0]) {
            snprintf(out, cap, "%s", fn->name);
            return;
        }
    }
    snprintf(out, cap, "sub_%llx", (unsigned long long)va);
}

int intel_find_string_at(const IntelCtx *ctx, uint64_t va) {
    int i;
    if (!ctx || !ctx->strings || ctx->nstrings <= 0 || va == 0) return -1;
    for (i = 0; i < ctx->nstrings; i++) {
        const BinString *s = &ctx->strings[i];
        if (s->va && va >= s->va && s->len > 0 && va - s->va < (uint64_t)s->len)
            return i;
    }
    return -1;
}

static uint32_t classify_api_name(const char *name) {
    uint32_t c = 0;
    if (!name || !name[0]) return 0;
    if (ci_contains(name, "crypt") || ci_contains(name, "aes") || ci_contains(name, "sha") ||
        ci_contains(name, "md5") || ci_contains(name, "rc4") || ci_contains(name, "chacha") ||
        ci_contains(name, "hash") || ci_contains(name, "cipher") || ci_contains(name, "hmac"))
        c |= CAP_CRYPTO;
    if (ci_contains(name, "debugger") || ci_contains(name, "ptrace") || ci_contains(name, "debugbreak") ||
        ci_contains(name, "outputdebug") || ci_contains(name, "ntqueryinformationprocess") ||
        ci_contains(name, "ntsetinformationthread") || ci_contains(name, "gettickcount"))
        c |= CAP_ANTIDEBUG;
    if (ci_contains(name, "socket") || ci_contains(name, "connect") || ci_contains(name, "send") ||
        ci_contains(name, "recv") || ci_contains(name, "wsa") || ci_contains(name, "internet") ||
        ci_contains(name, "http") || ci_contains(name, "urldownload") || ci_contains(name, "curl") ||
        ci_contains(name, "getaddrinfo"))
        c |= CAP_NETWORK;
    if (ci_contains(name, "file") || ci_contains(name, "fopen") || ci_contains(name, "fread") ||
        ci_contains(name, "fwrite") || ci_contains(name, "open") || ci_contains(name, "read") ||
        ci_contains(name, "write") || ci_contains(name, "unlink") || ci_contains(name, "directory"))
        c |= CAP_FILEIO;
    if (ci_contains(name, "process") || ci_contains(name, "thread") || ci_contains(name, "fork") ||
        ci_contains(name, "service") || ci_contains(name, "token") || ci_contains(name, "privilege"))
        c |= CAP_PROCESS;
    if (ci_contains(name, "virtualalloc") || ci_contains(name, "virtualprotect") ||
        ci_contains(name, "mprotect") || ci_contains(name, "mmap") || ci_contains(name, "heapalloc") ||
        ci_contains(name, "writeprocessmemory") || ci_contains(name, "readprocessmemory"))
        c |= CAP_MEMORY;
    if (ci_contains(name, "exec") || ci_contains(name, "system") || ci_contains(name, "popen") ||
        ci_contains(name, "shell") || ci_contains(name, "dlopen") || ci_contains(name, "loadlibrary") ||
        ci_contains(name, "getprocaddress"))
        c |= CAP_EXEC;
    return c;
}

void intel_format_caps(uint32_t caps, char *out, size_t cap) {
    static const struct { uint32_t bit; const char *name; } TABLE[] = {
        { CAP_CRYPTO,     "crypto" },
        { CAP_ANTIDEBUG,  "anti-debug" },
        { CAP_NETWORK,    "network" },
        { CAP_FILEIO,     "file-io" },
        { CAP_PROCESS,    "process" },
        { CAP_MEMORY,     "memory" },
        { CAP_EXEC,       "exec/loader" },
        { CAP_FLATTENED,  "flattened" },
        { CAP_OBFUSCATED, "obfuscated" },
        { CAP_COMPLEX,    "complex" },
        { CAP_STRINGS,    "strings" }
    };
    size_t i, pos = 0;
    if (!out || cap == 0) return;
    out[0] = '\0';
    for (i = 0; i < sizeof TABLE / sizeof TABLE[0]; i++) {
        if (caps & TABLE[i].bit) {
            int w = snprintf(out + pos, cap - pos, "%s%s", pos ? ", " : "", TABLE[i].name);
            if (w > 0 && (size_t)w < cap - pos) pos += (size_t)w;
        }
    }
    if (!out[0]) snprintf(out, cap, "general");
}

static bool u64_list_push(uint64_t *arr, int *n, int cap, uint64_t v) {
    int i;
    for (i = 0; i < *n; i++) if (arr[i] == v) return false;
    if (*n >= cap) return false;
    arr[(*n)++] = v;
    return true;
}

static bool int_list_push(int *arr, int *n, int cap, int v) {
    int i;
    for (i = 0; i < *n; i++) if (arr[i] == v) return false;
    if (*n >= cap) return false;
    arr[(*n)++] = v;
    return true;
}

static bool parse_u64_token(const char *s, uint64_t *out) {
    char *end = NULL;
    unsigned long long v;
    if (!s) return false;
    while (*s == ' ' || *s == '#') s++;
    if (!*s) return false;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) v = strtoull(s, &end, 16);
    else if (isdigit((unsigned char)s[0])) v = strtoull(s, &end, 10);
    else return false;
    if (!end || end == s) return false;
    *out = (uint64_t)v;
    return true;
}

/* ---------------- function intelligence ---------------- */
bool intel_analyze_func(const IntelCtx *ctx, const BinFunction *fn, FuncIntel *out) {
    CfgBlock *cfg = NULL;
    int ncfg = 0, i;
    uint64_t fsize;
    size_t start_off = 0;
    bool arg_used[6];
    int xor_count = 0, rot_count = 0;
    if (!ctx || !ctx->bin || !ctx->bin->data || !fn || !out) return false;
    memset(out, 0, sizeof *out);
    memset(arg_used, 0, sizeof arg_used);

    out->addr = fn->addr;
    out->off = fn->off;
    fsize = fn->size ? fn->size : 0x400;
    out->size = fn->size;
    intel_resolve_name(ctx, fn->addr, out->name, sizeof out->name);
    if (ctx->resolve_proto)
        ctx->resolve_proto(ctx->user_ctx, fn->addr, out->proto, sizeof out->proto);

    /* CFG metrics: blocks, edges, loops, cyclomatic complexity */
    ncfg = cfg_build(ctx->bin, fn->addr, fsize, &cfg);
    if (ncfg > 0 && cfg) {
        int edges = 0, loops = 0, total_ins = 0;
        for (i = 0; i < ncfg; i++) {
            total_ins += cfg[i].ninsn;
            if (cfg[i].succ1 >= 0 && cfg[i].succ1 < ncfg) {
                edges++;
                if (cfg[i].succ1 <= i) loops++;
            }
            if (cfg[i].succ2 >= 0 && cfg[i].succ2 < ncfg) {
                edges++;
                if (cfg[i].succ2 <= i) loops++;
            }
        }
        out->nblocks = ncfg;
        out->nedges = edges;
        out->nloops = loops;
        out->ninsns = total_ins;
        out->complexity = edges - ncfg + 2;
        if (out->complexity < 1) out->complexity = 1;
        free(cfg);
    }

    /* Callers + Callees + Data refs from directed xref edges */
    if (ctx->edges && ctx->nedges > 0) {
        XrefEdge tmp[128];
        int nt = analysis_xrefs_to(ctx->edges, ctx->nedges, fn->addr, 1, tmp, 128);
        for (i = 0; i < nt && i < 128; i++) {
            if (tmp[i].kind == XREF_CALL || tmp[i].kind == XREF_JMP) {
                const BinFunction *cf = find_func_containing(ctx, tmp[i].from_va);
                uint64_t cva = cf ? cf->addr : tmp[i].from_va;
                u64_list_push(out->callers, &out->ncallers, INTEL_MAX_REFS, cva);
            }
        }
        nt = analysis_xrefs_from(ctx->edges, ctx->nedges, fn->addr, fsize, tmp, 128);
        for (i = 0; i < nt && i < 128; i++) {
            if (tmp[i].kind == XREF_CALL) {
                char cname[96];
                u64_list_push(out->callees, &out->ncallees, INTEL_MAX_REFS, tmp[i].to_va);
                intel_resolve_name(ctx, tmp[i].to_va, cname, sizeof cname);
                out->caps |= classify_api_name(cname);
            } else if (tmp[i].kind == XREF_DATA) {
                int si = intel_find_string_at(ctx, tmp[i].to_va);
                if (si >= 0) int_list_push(out->str_idx, &out->nstrs, INTEL_MAX_REFS, si);
            }
        }
    }

    /* Instruction scan: stack frame, arg register reads before writes, crypto/xor idioms, ADRP+ADD strings */
    if (binary_va_to_off(ctx->bin, fn->addr, &start_off)) {
        size_t off = start_off, end_off = start_off + (size_t)(fsize > 0x10000 ? 0x10000 : fsize);
        uint64_t va = fn->addr;
        uint64_t adrp_page[32];
        bool adrp_valid[32];
        int guard = 0;
        memset(adrp_page, 0, sizeof adrp_page);
        memset(adrp_valid, 0, sizeof adrp_valid);
        if (end_off > ctx->bin->len) end_off = ctx->bin->len;
        while (off < end_off && guard++ < 4096) {
            Insn ins;
            int step = disasm_at(ctx->bin, off, va, &ins);
            if (step < 1) step = 1;
            /* stack frame probe (first 12 insns) */
            if (guard <= 12 && out->stack_frame == 0) {
                if (!strcmp(ins.mnemonic, "sub") &&
                    (!strncmp(ins.operands, "rsp, ", 5) || !strncmp(ins.operands, "sp, sp, ", 8))) {
                    const char *imm = strrchr(ins.operands, ',');
                    uint64_t sz = 0;
                    if (imm && parse_u64_token(imm + 1, &sz) && sz <= 0x100000)
                        out->stack_frame = (int)sz;
                } else if (!strcmp(ins.mnemonic, "stp") && strstr(ins.operands, "[sp, #-")) {
                    const char *p = strstr(ins.operands, "#-");
                    uint64_t sz = 0;
                    if (p && parse_u64_token(p + 2, &sz) && sz <= 0x100000)
                        out->stack_frame = (int)sz;
                }
            }
            /* quick arg usage heuristic in first 16 insns */
            if (guard <= 16) {
                if (ctx->bin->arch == ARCH_ARM64) {
                    static const char *const A64R[6] = { "x0", "x1", "x2", "x3", "x4", "x5" };
                    static const char *const A64W[6] = { "w0", "w1", "w2", "w3", "w4", "w5" };
                    int k;
                    const char *comma = strchr(ins.operands, ',');
                    if (comma) {
                        for (k = 0; k < 6; k++)
                            if (strstr(comma, A64R[k]) || strstr(comma, A64W[k])) arg_used[k] = true;
                    }
                } else {
                    static const char *const X64R[6] = { "rdi", "rsi", "rdx", "rcx", "r8", "r9" };
                    static const char *const X32R[6] = { "edi", "esi", "edx", "ecx", "r8d", "r9d" };
                    int k;
                    const char *comma = strchr(ins.operands, ',');
                    if (comma) {
                        for (k = 0; k < 6; k++)
                            if (strstr(comma, X64R[k]) || strstr(comma, X32R[k])) arg_used[k] = true;
                    }
                }
            }
            /* crypto/bit-mixing idiom hints */
            if (!strcmp(ins.mnemonic, "xor") || !strcmp(ins.mnemonic, "eor")) {
                /* exclude self-zeroing xor reg, reg */
                const char *cm = strstr(ins.operands, ", ");
                if (cm) {
                    size_t n1 = (size_t)(cm - ins.operands);
                    if (strncmp(ins.operands, cm + 2, n1) != 0 || cm[2 + n1] != '\0')
                        xor_count++;
                }
            } else if (!strcmp(ins.mnemonic, "rol") || !strcmp(ins.mnemonic, "ror") ||
                       !strcmp(ins.mnemonic, "aesenc") || !strcmp(ins.mnemonic, "sha256rnds2")) {
                rot_count++;
            }
            /* ARM64 ADRP + ADD page fusion for string reference recovery */
            if (ctx->bin->arch == ARCH_ARM64) {
                if (!strcmp(ins.mnemonic, "adrp") && ins.has_target && ins.operands[0] == 'x') {
                    int rn = atoi(ins.operands + 1);
                    if (rn >= 0 && rn < 31) { adrp_page[rn] = ins.target; adrp_valid[rn] = true; }
                } else if (!strcmp(ins.mnemonic, "add") && ins.operands[0] == 'x') {
                    const char *c1 = strstr(ins.operands, ", x");
                    const char *c2 = c1 ? strstr(c1 + 2, ", #") : NULL;
                    if (c1 && c2) {
                        int rs = atoi(c1 + 3);
                        uint64_t addimm = 0;
                        if (rs >= 0 && rs < 31 && adrp_valid[rs] && parse_u64_token(c2 + 2, &addimm)) {
                            uint64_t target = adrp_page[rs] + addimm;
                            int si = intel_find_string_at(ctx, target);
                            if (si >= 0) int_list_push(out->str_idx, &out->nstrs, INTEL_MAX_REFS, si);
                        }
                    }
                }
            }
            if (ins.has_ref) {
                int si = intel_find_string_at(ctx, ins.ref);
                if (si >= 0) int_list_push(out->str_idx, &out->nstrs, INTEL_MAX_REFS, si);
            }
            off += (size_t)step;
            va += (uint64_t)step;
        }
        {
            int k;
            for (k = 5; k >= 0; k--) {
                if (arg_used[k]) { out->inferred_args = k + 1; break; }
            }
        }
    }
    if (xor_count >= 2 || rot_count >= 1) out->caps |= CAP_CRYPTO;
    if (out->nstrs > 0) out->caps |= CAP_STRINGS;
    if (out->complexity >= 8 || out->nloops >= 2) out->caps |= CAP_COMPLEX;

    /* Fold in deobf findings inside this function */
    if (ctx->deobf && ctx->deobf_ran) {
        const DeobfResults *dr = ctx->deobf;
        for (i = 0; i < dr->nflats; i++) {
            if (dr->flats[i].func_addr == fn->addr) {
                out->is_flattened = true;
                out->caps |= CAP_FLATTENED | CAP_OBFUSCATED;
            }
        }
        for (i = 0; i < dr->nannots; i++) {
            uint64_t ava = dr->annots[i].va;
            if (ava >= fn->addr && ava - fn->addr < fsize) {
                if (dr->annots[i].kind == ANN_JUNK) out->n_junk++;
                else if (dr->annots[i].kind == ANN_OPAQUE) out->n_opaque++;
                else if (dr->annots[i].kind == ANN_ANTIDEBUG) {
                    out->n_antidebug++;
                    out->caps |= CAP_ANTIDEBUG;
                }
            }
        }
        for (i = 0; i < dr->nhashes; i++) {
            uint64_t hva = 0;
            if (binary_off_to_va(ctx->bin, dr->hashes[i].off, &hva) &&
                hva >= fn->addr && hva - fn->addr < fsize) {
                out->n_api_hashes++;
                out->caps |= CAP_OBFUSCATED;
                if (dr->hashes[i].resolved[0])
                    out->caps |= classify_api_name(dr->hashes[i].resolved);
            }
        }
        for (i = 0; i < dr->nstrs; i++) {
            if (dr->strs[i].off >= fn->off && dr->strs[i].off - fn->off < (size_t)fsize) {
                out->n_deobf_strs++;
                out->caps |= CAP_OBFUSCATED | CAP_STRINGS;
            }
        }
        if (out->n_junk >= 3 || out->n_opaque > 0) out->caps |= CAP_OBFUSCATED;
    }

    /* Risk / priority score (0..100) */
    {
        int s = 5;
        if (out->is_flattened) s += 30;
        if (out->n_antidebug > 0) s += 25;
        if (out->n_api_hashes > 0) s += 15 + (out->n_api_hashes > 3 ? 10 : out->n_api_hashes * 3);
        if (out->n_deobf_strs > 0) s += 15;
        if (out->caps & CAP_EXEC) s += 18;
        if (out->caps & CAP_MEMORY) s += 12;
        if (out->caps & CAP_NETWORK) s += 12;
        if (out->caps & CAP_CRYPTO) s += 10;
        if (out->caps & CAP_PROCESS) s += 8;
        if (out->n_opaque > 0) s += 10;
        if (out->n_junk >= 3) s += 8;
        if (out->complexity >= 6) s += 8;
        if (out->nloops >= 1) s += 5;
        if (out->nstrs >= 2) s += 5;
        if (ctx->bin->entry && fn->addr == ctx->bin->entry) s += 10;
        if (s > 100) s = 100;
        out->risk_score = s;
    }
    return true;
}

/* ---------------- structured pseudocode decompiler lifter ---------------- */
typedef struct {
    char  *buf;
    size_t len;
    size_t cap;
} PseudoOut;

static void po_printf(PseudoOut *po, const char *fmt, ...) {
    va_list ap;
    int w;
    if (!po || !po->buf || po->len + 1 >= po->cap) return;
    va_start(ap, fmt);
    w = vsnprintf(po->buf + po->len, po->cap - po->len, fmt, ap);
    va_end(ap);
    if (w > 0) {
        size_t avail = po->cap - po->len - 1;
        po->len += (size_t)w < avail ? (size_t)w : avail;
    }
}

static void split_ops(const char *operands, char *op1, size_t c1, char *op2, size_t c2,
                      char *op3, size_t c3) {
    const char *p = operands ? operands : "";
    const char *a, *b;
    int depth = 0;
    op1[0] = op2[0] = op3[0] = '\0';
    a = p;
    while (*p) {
        if (*p == '[') depth++;
        else if (*p == ']' && depth > 0) depth--;
        else if (*p == ',' && depth == 0) break;
        p++;
    }
    {
        size_t n = (size_t)(p - a);
        while (n > 0 && a[n - 1] == ' ') n--;
        if (n >= c1) n = c1 - 1;
        memcpy(op1, a, n); op1[n] = '\0';
    }
    if (*p != ',') return;
    p++;
    while (*p == ' ') p++;
    b = p;
    depth = 0;
    while (*p) {
        if (*p == '[') depth++;
        else if (*p == ']' && depth > 0) depth--;
        else if (*p == ',' && depth == 0) break;
        p++;
    }
    {
        size_t n = (size_t)(p - b);
        while (n > 0 && b[n - 1] == ' ') n--;
        if (n >= c2) n = c2 - 1;
        memcpy(op2, b, n); op2[n] = '\0';
    }
    if (*p != ',') return;
    p++;
    while (*p == ' ') p++;
    snprintf(op3, c3, "%s", p);
}

static void pretty_operand(const char *raw, char *out, size_t cap) {
    if (!raw || !raw[0]) { out[0] = '\0'; return; }
    /* Friendly stack variable names: [rbp - 0x10] / [rbp-0x10] / [rsp+0x8] */
    if (strstr(raw, "[rbp-") || strstr(raw, "[rbp - ")) {
        const char *p = strchr(raw, '-');
        uint64_t d = 0;
        if (p && parse_u64_token(p + 1, &d)) {
            snprintf(out, cap, "var_%llx", (unsigned long long)d);
            return;
        }
    }
    if (strstr(raw, "[rbp+") || strstr(raw, "[rbp + ")) {
        const char *p = strchr(raw, '+');
        uint64_t d = 0;
        if (p && parse_u64_token(p + 1, &d)) {
            snprintf(out, cap, "arg_%llx", (unsigned long long)d);
            return;
        }
    }
    if (raw[0] == '#') raw++; /* strip ARM64 '#' immediate prefix */
    snprintf(out, cap, "%s", raw);
}

static const char *jcc_cond_op(const char *mn) {
    if (!strcmp(mn, "je") || !strcmp(mn, "jz") || !strcmp(mn, "b.eq")) return "==";
    if (!strcmp(mn, "jne") || !strcmp(mn, "jnz") || !strcmp(mn, "b.ne")) return "!=";
    if (!strcmp(mn, "jl") || !strcmp(mn, "jnge") || !strcmp(mn, "jb") || !strcmp(mn, "b.lt") || !strcmp(mn, "b.lo")) return "<";
    if (!strcmp(mn, "jle") || !strcmp(mn, "jng") || !strcmp(mn, "jbe") || !strcmp(mn, "b.le") || !strcmp(mn, "b.ls")) return "<=";
    if (!strcmp(mn, "jg") || !strcmp(mn, "jnle") || !strcmp(mn, "ja") || !strcmp(mn, "b.gt") || !strcmp(mn, "b.hi")) return ">";
    if (!strcmp(mn, "jge") || !strcmp(mn, "jnl") || !strcmp(mn, "jae") || !strcmp(mn, "b.ge") || !strcmp(mn, "b.hs")) return ">=";
    if (!strcmp(mn, "js") || !strcmp(mn, "b.mi")) return "< 0 /*";
    if (!strcmp(mn, "jns") || !strcmp(mn, "b.pl")) return ">= 0 /*";
    return "?=";
}

static const char *find_hash_note_at(const IntelCtx *ctx, size_t off) {
    int i;
    if (!ctx || !ctx->deobf || !ctx->deobf_ran) return NULL;
    for (i = 0; i < ctx->deobf->nhashes; i++) {
        if (ctx->deobf->hashes[i].off == off && ctx->deobf->hashes[i].resolved[0])
            return ctx->deobf->hashes[i].resolved;
    }
    return NULL;
}

static const char *find_deobf_note_at(const IntelCtx *ctx, size_t off) {
    int i;
    if (!ctx || !ctx->deobf || !ctx->deobf_ran) return NULL;
    for (i = 0; i < ctx->deobf->nannots; i++) {
        if (ctx->deobf->annots[i].off == off)
            return ctx->deobf->annots[i].note;
    }
    return NULL;
}

size_t intel_decompile_func(const IntelCtx *ctx, const BinFunction *fn,
                            char *out, size_t cap) {
    PseudoOut po;
    FuncIntel fi;
    CfgBlock *cfg = NULL;
    int ncfg, bi, li;
    uint64_t fsize;
    bool *is_loop_hdr = NULL;
    bool *has_label = NULL;
    char caps_buf[160];
    if (!ctx || !ctx->bin || !ctx->bin->data || !fn || !out || cap < 64) return 0;
    out[0] = '\0';
    po.buf = out; po.len = 0; po.cap = cap;

    fsize = fn->size ? fn->size : 0x400;
    memset(&fi, 0, sizeof fi);
    intel_analyze_func(ctx, fn, &fi);
    intel_format_caps(fi.caps, caps_buf, sizeof caps_buf);

    /* Header comment with intelligence summary */
    po_printf(&po, "/* Function: %s @ 0x%llx (size: 0x%llx, arch: %s)\n",
              fi.name, (unsigned long long)fn->addr, (unsigned long long)fn->size,
              binary_arch_name(ctx->bin->arch));
    po_printf(&po, " * CFG: %d blocks, %d edges, complexity %d, loops %d, stack %d B\n",
              fi.nblocks, fi.nedges, fi.complexity, fi.nloops, fi.stack_frame);
    po_printf(&po, " * Callers: %d | Callees: %d | Strings: %d | Risk: %d/100 [%s]\n",
              fi.ncallers, fi.ncallees, fi.nstrs, fi.risk_score, caps_buf);
    if (fi.is_flattened)
        po_printf(&po, " * WARNING: Control-flow flattening detected (see Deobf tab)\n");
    if (fi.n_antidebug > 0)
        po_printf(&po, " * WARNING: %d anti-debug indicator(s) inside function\n", fi.n_antidebug);
    po_printf(&po, " */\n");

    /* Function signature */
    if (fi.proto[0]) {
        po_printf(&po, "%s {\n", fi.proto);
    } else {
        int a;
        po_printf(&po, "int64_t %s(", fi.name);
        if (fi.inferred_args == 0) {
            po_printf(&po, "void");
        } else {
            for (a = 0; a < fi.inferred_args; a++) {
                const char *rname = (ctx->bin->arch == ARCH_ARM64)
                    ? (a == 0 ? "x0" : a == 1 ? "x1" : a == 2 ? "x2" : a == 3 ? "x3" : a == 4 ? "x4" : "x5")
                    : (a == 0 ? "rdi" : a == 1 ? "rsi" : a == 2 ? "rdx" : a == 3 ? "rcx" : a == 4 ? "r8" : "r9");
                po_printf(&po, "%sint64_t arg%d /* %s */", a ? ", " : "", a + 1, rname);
            }
        }
        po_printf(&po, ") {\n");
    }
    if (fi.stack_frame > 0)
        po_printf(&po, "    /* stack frame: 0x%x (%d) bytes */\n", fi.stack_frame, fi.stack_frame);

    ncfg = cfg_build(ctx->bin, fn->addr, fsize, &cfg);
    if (ncfg <= 0 || !cfg) {
        po_printf(&po, "    /* unable to construct CFG for this address range */\n}\n");
        free(cfg);
        return po.len;
    }

    is_loop_hdr = (bool *)calloc((size_t)ncfg, sizeof(bool));
    has_label = (bool *)calloc((size_t)ncfg, sizeof(bool));
    if (is_loop_hdr && has_label) {
        for (bi = 0; bi < ncfg; bi++) {
            int s1 = cfg[bi].succ1, s2 = cfg[bi].succ2;
            if (s1 >= 0 && s1 < ncfg && cfg[bi].edge1_kind == EDGE_BRANCH) {
                has_label[s1] = true;
                if (s1 <= bi) is_loop_hdr[s1] = true;
            }
            if (s2 >= 0 && s2 < ncfg && s2 != bi + 1)
                has_label[s2] = true;
        }
    }

    for (bi = 0; bi < ncfg && po.len + 256 < po.cap; bi++) {
        const CfgBlock *blk = &cfg[bi];
        size_t coff = blk->off;
        uint64_t cva = blk->va;
        char last_cmp_lhs[64], last_cmp_rhs[64];
        bool have_cmp = false, last_was_test = false;
        uint64_t adrp_page[32];
        bool adrp_ok[32];
        last_cmp_lhs[0] = last_cmp_rhs[0] = '\0';
        memset(adrp_page, 0, sizeof adrp_page);
        memset(adrp_ok, 0, sizeof adrp_ok);

        if (bi > 0 && has_label && has_label[bi]) {
            po_printf(&po, "\nloc_%llx:%s\n", (unsigned long long)blk->va,
                      (is_loop_hdr && is_loop_hdr[bi]) ? "  /* loop header */" : "");
        }

        for (li = 0; li < blk->ninsn && po.len + 160 < po.cap; li++) {
            Insn ins;
            int step = disasm_at(ctx->bin, coff, cva, &ins);
            char op1[64], op2[64], op3[64], p1[64], p2[64], p3[64];
            char note[192], cmt[128];
            const char *hnote, *dnote;
            if (step < 1) step = 1;
            note[0] = cmt[0] = '\0';
            split_ops(ins.operands, op1, sizeof op1, op2, sizeof op2, op3, sizeof op3);
            pretty_operand(op1, p1, sizeof p1);
            pretty_operand(op2, p2, sizeof p2);
            pretty_operand(op3, p3, sizeof p3);

            /* Gather inline annotations (comments, API hashes, strings, deobf notes) */
            if (ctx->resolve_comment && ctx->resolve_comment(ctx->user_ctx, cva, cmt, sizeof cmt) && cmt[0])
                snprintf(note, sizeof note, " // %s", cmt);
            hnote = find_hash_note_at(ctx, coff);
            if (hnote) {
                size_t nl = strlen(note);
                snprintf(note + nl, sizeof note - nl, " /* API: %s */", hnote);
            }
            dnote = find_deobf_note_at(ctx, coff);
            if (dnote && !strstr(dnote, "junk")) {
                size_t nl = strlen(note);
                snprintf(note + nl, sizeof note - nl, " /* %s */", dnote);
            }

            /* Resolve data/string target for RIP-relative or ADRP+ADD */
            {
                uint64_t ref_va = 0;
                if (ins.has_ref) ref_va = ins.ref;
                else if (ins.has_target && !ins.is_branch) ref_va = ins.target;

                if (ctx->bin->arch == ARCH_ARM64 && !strcmp(ins.mnemonic, "adrp") &&
                    ins.has_target && op1[0] == 'x') {
                    int rn = atoi(op1 + 1);
                    if (rn >= 0 && rn < 31) { adrp_page[rn] = ins.target; adrp_ok[rn] = true; }
                    coff += (size_t)step; cva += (uint64_t)step;
                    continue;
                }
                if (ctx->bin->arch == ARCH_ARM64 && !strcmp(ins.mnemonic, "add") &&
                    op2[0] == 'x' && op3[0] == '#') {
                    int rs = atoi(op2 + 1);
                    uint64_t imm = 0;
                    if (rs >= 0 && rs < 31 && adrp_ok[rs] && parse_u64_token(op3, &imm)) {
                        ref_va = adrp_page[rs] + imm;
                        {
                            int si = intel_find_string_at(ctx, ref_va);
                            if (si >= 0) {
                                po_printf(&po, "    %s = \"%s\";%s\n", p1, ctx->strings[si].text, note);
                                coff += (size_t)step; cva += (uint64_t)step;
                                continue;
                            } else {
                                char rname[96];
                                intel_resolve_name(ctx, ref_va, rname, sizeof rname);
                                po_printf(&po, "    %s = &%s; /* 0x%llx */%s\n", p1, rname,
                                          (unsigned long long)ref_va, note);
                                coff += (size_t)step; cva += (uint64_t)step;
                                continue;
                            }
                        }
                    }
                }
                if (ref_va) {
                    int si = intel_find_string_at(ctx, ref_va);
                    if (si >= 0 && (!strcmp(ins.mnemonic, "lea") || !strcmp(ins.mnemonic, "adr") ||
                                    !strcmp(ins.mnemonic, "mov") || !strcmp(ins.mnemonic, "ldr"))) {
                        po_printf(&po, "    %s = \"%s\";%s\n", p1, ctx->strings[si].text, note);
                        coff += (size_t)step; cva += (uint64_t)step;
                        continue;
                    }
                }
            }

            /* Skip pure frame boilerplate unless commented */
            if (!note[0] &&
                (!strcmp(ins.mnemonic, "endbr64") || !strcmp(ins.mnemonic, "nop") ||
                 !strcmp(ins.mnemonic, "bti") || !strcmp(ins.mnemonic, "paciasp") ||
                 !strcmp(ins.mnemonic, "autiasp") ||
                 (!strcmp(ins.mnemonic, "push") && !strcmp(op1, "rbp")) ||
                 (!strcmp(ins.mnemonic, "pop") && !strcmp(op1, "rbp")) ||
                 (!strcmp(ins.mnemonic, "mov") && !strcmp(op1, "rbp") && !strcmp(op2, "rsp")) ||
                 (!strcmp(ins.mnemonic, "leave")))) {
                coff += (size_t)step; cva += (uint64_t)step;
                continue;
            }

            /* Lift instruction idioms */
            if (!strcmp(ins.mnemonic, "ret")) {
                const char *rreg = (ctx->bin->arch == ARCH_ARM64) ? "x0" : "rax";
                po_printf(&po, "    return %s;%s\n", rreg, note);
            } else if (ins.is_call) {
                char target[128];
                const char *rreg = (ctx->bin->arch == ARCH_ARM64) ? "x0" : "rax";
                if (ins.has_target) intel_resolve_name(ctx, ins.target, target, sizeof target);
                else snprintf(target, sizeof target, "(%s)", p1);
                po_printf(&po, "    %s = %s();%s\n", rreg, target, note);
                have_cmp = false;
            } else if (!strcmp(ins.mnemonic, "cmp")) {
                snprintf(last_cmp_lhs, sizeof last_cmp_lhs, "%s", p1);
                snprintf(last_cmp_rhs, sizeof last_cmp_rhs, "%s", p2);
                have_cmp = true; last_was_test = false;
                if (note[0]) po_printf(&po, "    /* cmp %s, %s */%s\n", p1, p2, note);
            } else if (!strcmp(ins.mnemonic, "test") || !strcmp(ins.mnemonic, "tst")) {
                snprintf(last_cmp_lhs, sizeof last_cmp_lhs, "%s", p1);
                snprintf(last_cmp_rhs, sizeof last_cmp_rhs, "%s", p2);
                have_cmp = true; last_was_test = true;
                if (note[0]) po_printf(&po, "    /* test %s, %s */%s\n", p1, p2, note);
            } else if (!strcmp(ins.mnemonic, "cbz") || !strcmp(ins.mnemonic, "cbnz")) {
                const char *op = !strcmp(ins.mnemonic, "cbz") ? "==" : "!=";
                po_printf(&po, "    if (%s %s 0) goto loc_%llx;%s\n",
                          p1, op, (unsigned long long)ins.target, note);
            } else if (ins.is_branch && !ins.is_call) {
                if (!strcmp(ins.mnemonic, "jmp") || !strcmp(ins.mnemonic, "b")) {
                    if (ins.has_target) {
                        if (ins.target >= fn->addr && ins.target - fn->addr < fsize)
                            po_printf(&po, "    goto loc_%llx;%s%s\n",
                                      (unsigned long long)ins.target,
                                      ins.target <= cva ? " /* loop */" : "", note);
                        else {
                            char tn[96];
                            intel_resolve_name(ctx, ins.target, tn, sizeof tn);
                            po_printf(&po, "    return %s(); /* tailcall */%s\n", tn, note);
                        }
                    } else {
                        po_printf(&po, "    goto *(%s);%s\n", p1, note);
                    }
                } else {
                    const char *cop = jcc_cond_op(ins.mnemonic);
                    if (have_cmp) {
                        if (last_was_test && !strcmp(last_cmp_lhs, last_cmp_rhs))
                            po_printf(&po, "    if (%s %s 0) goto loc_%llx;%s%s\n",
                                      last_cmp_lhs, cop, (unsigned long long)ins.target,
                                      ins.target <= cva ? " /* loop */" : "", note);
                        else if (last_was_test)
                            po_printf(&po, "    if ((%s & %s) %s 0) goto loc_%llx;%s%s\n",
                                      last_cmp_lhs, last_cmp_rhs, cop, (unsigned long long)ins.target,
                                      ins.target <= cva ? " /* loop */" : "", note);
                        else
                            po_printf(&po, "    if (%s %s %s) goto loc_%llx;%s%s\n",
                                      last_cmp_lhs, cop, last_cmp_rhs, (unsigned long long)ins.target,
                                      ins.target <= cva ? " /* loop */" : "", note);
                    } else {
                        po_printf(&po, "    if (cond_%s) goto loc_%llx;%s\n",
                                  ins.mnemonic, (unsigned long long)ins.target, note);
                    }
                }
            } else if (!strcmp(ins.mnemonic, "xor") || !strcmp(ins.mnemonic, "eor")) {
                if (!op3[0] && !strcmp(p1, p2))
                    po_printf(&po, "    %s = 0;%s\n", p1, note);
                else if (op3[0])
                    po_printf(&po, "    %s = %s ^ %s;%s\n", p1, p2, p3, note);
                else
                    po_printf(&po, "    %s ^= %s;%s\n", p1, p2, note);
            } else if (!strcmp(ins.mnemonic, "mov") || !strcmp(ins.mnemonic, "movzx") ||
                       !strcmp(ins.mnemonic, "movsx") || !strcmp(ins.mnemonic, "movsxd") ||
                       !strcmp(ins.mnemonic, "movz") || !strcmp(ins.mnemonic, "ldr") ||
                       !strcmp(ins.mnemonic, "ldrb") || !strcmp(ins.mnemonic, "ldrh")) {
                po_printf(&po, "    %s = %s;%s\n", p1, p2, note);
            } else if (!strcmp(ins.mnemonic, "str") || !strcmp(ins.mnemonic, "strb") ||
                       !strcmp(ins.mnemonic, "strh")) {
                po_printf(&po, "    *%s = %s;%s\n", p2, p1, note);
            } else if (!strcmp(ins.mnemonic, "lea")) {
                po_printf(&po, "    %s = &(%s);%s\n", p1, p2, note);
            } else if (!strcmp(ins.mnemonic, "add") || !strcmp(ins.mnemonic, "adds")) {
                if (op3[0]) po_printf(&po, "    %s = %s + %s;%s\n", p1, p2, p3, note);
                else po_printf(&po, "    %s += %s;%s\n", p1, p2, note);
            } else if (!strcmp(ins.mnemonic, "sub") || !strcmp(ins.mnemonic, "subs")) {
                if (op3[0]) po_printf(&po, "    %s = %s - %s;%s\n", p1, p2, p3, note);
                else po_printf(&po, "    %s -= %s;%s\n", p1, p2, note);
            } else if (!strcmp(ins.mnemonic, "and") || !strcmp(ins.mnemonic, "ands")) {
                if (op3[0]) po_printf(&po, "    %s = %s & %s;%s\n", p1, p2, p3, note);
                else po_printf(&po, "    %s &= %s;%s\n", p1, p2, note);
            } else if (!strcmp(ins.mnemonic, "or") || !strcmp(ins.mnemonic, "orr")) {
                if (op3[0]) po_printf(&po, "    %s = %s | %s;%s\n", p1, p2, p3, note);
                else po_printf(&po, "    %s |= %s;%s\n", p1, p2, note);
            } else if (!strcmp(ins.mnemonic, "shl") || !strcmp(ins.mnemonic, "lsl")) {
                if (op3[0]) po_printf(&po, "    %s = %s << %s;%s\n", p1, p2, p3, note);
                else po_printf(&po, "    %s <<= %s;%s\n", p1, p2, note);
            } else if (!strcmp(ins.mnemonic, "shr") || !strcmp(ins.mnemonic, "sar") || !strcmp(ins.mnemonic, "lsr") || !strcmp(ins.mnemonic, "asr")) {
                if (op3[0]) po_printf(&po, "    %s = %s >> %s;%s\n", p1, p2, p3, note);
                else po_printf(&po, "    %s >>= %s;%s\n", p1, p2, note);
            } else if (!strcmp(ins.mnemonic, "imul") || !strcmp(ins.mnemonic, "mul")) {
                if (op3[0]) po_printf(&po, "    %s = %s * %s;%s\n", p1, p2, p3, note);
                else if (op2[0]) po_printf(&po, "    %s *= %s;%s\n", p1, p2, note);
                else po_printf(&po, "    rax *= %s;%s\n", p1, note);
            } else if (!strcmp(ins.mnemonic, "inc")) {
                po_printf(&po, "    %s++;%s\n", p1, note);
            } else if (!strcmp(ins.mnemonic, "dec")) {
                po_printf(&po, "    %s--;%s\n", p1, note);
            } else if (!strcmp(ins.mnemonic, "neg")) {
                po_printf(&po, "    %s = -%s;%s\n", p1, p1, note);
            } else if (!strcmp(ins.mnemonic, "not")) {
                po_printf(&po, "    %s = ~%s;%s\n", p1, p1, note);
            } else if (!strcmp(ins.mnemonic, "syscall") || !strcmp(ins.mnemonic, "svc")) {
                po_printf(&po, "    syscall();%s\n", note);
            } else {
                po_printf(&po, "    __asm(\"%s\");%s\n", ins.text, note);
            }
            coff += (size_t)step;
            cva += (uint64_t)step;
        }
    }
    po_printf(&po, "}\n");
    free(is_loop_hdr);
    free(has_label);
    free(cfg);
    return po.len;
}

/* ---------------- binary triage ---------------- */
static int cmp_target_desc(const void *pa, const void *pb) {
    const TriageTarget *a = (const TriageTarget *)pa, *c = (const TriageTarget *)pb;
    if (a->risk_score != c->risk_score) return c->risk_score - a->risk_score;
    if (a->complexity != c->complexity) return c->complexity - a->complexity;
    return (a->addr > c->addr) - (a->addr < c->addr);
}

bool intel_triage(const IntelCtx *ctx, BinaryTriage *out) {
    const BinaryFile *b;
    int i, def_funcs = 0;
    if (!ctx || !ctx->bin || !ctx->bin->data || !out) return false;
    b = ctx->bin;
    memset(out, 0, sizeof *out);

    out->has_nx = true;
    out->is_signed = (b->codesig_size > 0);
    out->total_funcs = ctx->nfuncs;
    out->total_strings = ctx->nstrings;
    out->total_xref_edges = ctx->nedges;
    if (ctx->entropy) {
        out->avg_entropy = ctx->entropy->avg;
        out->max_entropy = ctx->entropy->max;
    }

    /* PIE / ASLR heuristic */
    if (b->format == BIN_MACHO64 || b->format == BIN_MACHO32 || b->format == BIN_FAT)
        out->has_pie = true;
    else if ((b->format == BIN_ELF64 || b->format == BIN_ELF32) && b->len >= 18) {
        uint16_t e_type = (uint16_t)(b->data[16] | ((uint16_t)b->data[17] << 8));
        out->has_pie = (e_type == 3); /* ET_DYN */
    } else if (b->format == BIN_PE64 || b->format == BIN_PE32) {
        out->has_pie = (b->image_base >= 0x100000000ULL);
    }

    /* Sections: RWX & high-entropy */
    for (i = 0; i < b->nsec; i++) {
        const BinSection *s = &b->secs[i];
        if ((s->flags & BIN_SEC_WRITE) && (s->flags & BIN_SEC_EXEC)) {
            out->rwx_sections++;
            out->has_nx = false;
        }
        if (s->file_size >= 64 && s->file_off < b->len) {
            size_t len = (size_t)s->file_size;
            double se;
            if (len > b->len - (size_t)s->file_off) len = b->len - (size_t)s->file_off;
            se = shannon_entropy(b->data + s->file_off, len);
            if (se >= 7.0) {
                out->high_entropy_sections++;
                if (s->flags & BIN_SEC_EXEC) out->likely_packed = true;
            }
        }
    }
    if (out->max_entropy >= 7.5 && out->avg_entropy >= 6.5) out->likely_packed = true;

    /* Symbols & suspicious imports */
    for (i = 0; i < b->nsym; i++) {
        if (b->syms[i].defined && b->syms[i].type == 2) def_funcs++;
        if (b->syms[i].name[0]) {
            uint32_t c = classify_api_name(b->syms[i].name);
            if ((c & (CAP_ANTIDEBUG | CAP_EXEC | CAP_MEMORY | CAP_CRYPTO | CAP_NETWORK)) &&
                out->nsusp_apis < TRIAGE_MAX_SUSP) {
                int k, dup = 0;
                for (k = 0; k < out->nsusp_apis; k++)
                    if (!strcmp(out->suspicious_apis[k], b->syms[i].name)) { dup = 1; break; }
                if (!dup)
                    snprintf(out->suspicious_apis[out->nsusp_apis++], 96, "%s", b->syms[i].name);
            }
        }
    }
    out->is_stripped = (def_funcs == 0 && ctx->nfuncs > 0);

    /* Deobfuscation summary */
    if (ctx->deobf && ctx->deobf_ran) {
        const DeobfResults *dr = ctx->deobf;
        out->deobf_strings = dr->nstrs;
        out->deobf_flattened = dr->nflats;
        for (i = 0; i < dr->nhashes; i++) {
            if (dr->hashes[i].resolved[0]) {
                out->deobf_hashes_resolved++;
                if (out->nsusp_apis < TRIAGE_MAX_SUSP) {
                    int k, dup = 0;
                    for (k = 0; k < out->nsusp_apis; k++)
                        if (!strcmp(out->suspicious_apis[k], dr->hashes[i].resolved)) { dup = 1; break; }
                    if (!dup)
                        snprintf(out->suspicious_apis[out->nsusp_apis++], 96, "[hash] %s", dr->hashes[i].resolved);
                }
            }
        }
        for (i = 0; i < dr->nannots; i++) {
            if (dr->annots[i].kind == ANN_ANTIDEBUG) out->deobf_antidebug++;
            else if (dr->annots[i].kind == ANN_JUNK) out->deobf_junk++;
            else if (dr->annots[i].kind == ANN_OPAQUE) out->deobf_opaque++;
        }
    }

    /* Rank priority functions (cap scan at 256 funcs for speed) */
    if (ctx->funcs && ctx->nfuncs > 0) {
        int lim = ctx->nfuncs < 256 ? ctx->nfuncs : 256;
        TriageTarget *all = (TriageTarget *)calloc((size_t)lim, sizeof(TriageTarget));
        if (all) {
            int n = 0;
            for (i = 0; i < lim; i++) {
                FuncIntel fi;
                if (intel_analyze_func(ctx, &ctx->funcs[i], &fi)) {
                    all[n].addr = fi.addr;
                    snprintf(all[n].name, sizeof all[n].name, "%s", fi.name);
                    all[n].risk_score = fi.risk_score;
                    all[n].complexity = fi.complexity;
                    all[n].ncallers = fi.ncallers;
                    all[n].ncallees = fi.ncallees;
                    all[n].caps = fi.caps;
                    n++;
                }
            }
            if (n > 1) qsort(all, (size_t)n, sizeof(TriageTarget), cmp_target_desc);
            out->ntop_targets = n < TRIAGE_MAX_TARGETS ? n : TRIAGE_MAX_TARGETS;
            for (i = 0; i < out->ntop_targets; i++) out->top_targets[i] = all[i];
            free(all);
        }
    }

    /* Overall risk & verdict */
    {
        int r = 10;
        if (out->likely_packed) r += 25;
        if (out->rwx_sections > 0) r += 15;
        if (out->deobf_flattened > 0) r += 20;
        if (out->deobf_antidebug > 0) r += 20;
        if (out->deobf_hashes_resolved > 0) r += 15;
        if (out->deobf_strings > 0) r += 10;
        if (out->nsusp_apis >= 3) r += 10;
        if (out->is_stripped) r += 5;
        if (out->ntop_targets > 0 && out->top_targets[0].risk_score > r)
            r = (r + out->top_targets[0].risk_score) / 2;
        if (r > 100) r = 100;
        out->overall_risk = r;
        if (r >= 70) snprintf(out->verdict, sizeof out->verdict, "HIGH-INTEREST / OBFUSCATED OR SENSITIVE CAPABILITIES");
        else if (r >= 40) snprintf(out->verdict, sizeof out->verdict, "MODERATE-INTEREST / REVIEW PRIORITY TARGETS");
        else snprintf(out->verdict, sizeof out->verdict, "STANDARD / LOW OBFUSCATION SIGNAL");
    }
    return true;
}

/* ---------------- N-hop call graph ---------------- */
int intel_call_graph(const IntelCtx *ctx, uint64_t root_va, int max_depth,
                     bool include_callers, CallGraphEdge *out, int max_edges) {
    uint64_t queue[256];
    int qdepth[256];
    int qh = 0, qt = 0, nedges = 0;
    if (!ctx || !ctx->edges || ctx->nedges <= 0 || !out || max_edges <= 0) return 0;
    if (max_depth < 1) max_depth = 1;
    if (max_depth > 4) max_depth = 4;

    /* Seed with root function VA */
    {
        const BinFunction *rf = find_func_containing(ctx, root_va);
        uint64_t rva = rf ? rf->addr : root_va;
        queue[qt] = rva; qdepth[qt] = 0; qt++;
    }

    while (qh < qt && nedges < max_edges) {
        uint64_t cur = queue[qh];
        int d = qdepth[qh];
        const BinFunction *cf;
        uint64_t csize;
        XrefEdge tmp[128];
        int n, i;
        qh++;
        if (d >= max_depth) continue;
        cf = find_func_containing(ctx, cur);
        csize = (cf && cf->size) ? cf->size : 0x400;

        /* Outgoing calls */
        n = analysis_xrefs_from(ctx->edges, ctx->nedges, cur, csize, tmp, 128);
        for (i = 0; i < n && i < 128 && nedges < max_edges; i++) {
            int k, dup = 0, seen = 0;
            uint64_t dst;
            if (tmp[i].kind != XREF_CALL) continue;
            dst = tmp[i].to_va;
            for (k = 0; k < nedges; k++)
                if (out[k].from_va == cur && out[k].to_va == dst) { dup = 1; break; }
            if (!dup) {
                out[nedges].from_va = cur;
                out[nedges].to_va = dst;
                out[nedges].depth = d + 1;
                nedges++;
            }
            for (k = 0; k < qt; k++) if (queue[k] == dst) { seen = 1; break; }
            if (!seen && qt < 256) { queue[qt] = dst; qdepth[qt] = d + 1; qt++; }
        }

        /* Incoming callers (1 hop from root or recursive) */
        if (include_callers && d == 0) {
            n = analysis_xrefs_to(ctx->edges, ctx->nedges, cur, 1, tmp, 128);
            for (i = 0; i < n && i < 128 && nedges < max_edges; i++) {
                const BinFunction *srcf;
                uint64_t sva;
                int k, dup = 0;
                if (tmp[i].kind != XREF_CALL) continue;
                srcf = find_func_containing(ctx, tmp[i].from_va);
                sva = srcf ? srcf->addr : tmp[i].from_va;
                for (k = 0; k < nedges; k++)
                    if (out[k].from_va == sva && out[k].to_va == cur) { dup = 1; break; }
                if (!dup) {
                    out[nedges].from_va = sva;
                    out[nedges].to_va = cur;
                    out[nedges].depth = -1; /* caller edge */
                    nedges++;
                }
            }
        }
    }
    return nedges;
}
