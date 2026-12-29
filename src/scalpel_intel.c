/* scalpel_intel.c - Reverse-engineering intelligence engine:
   function profiling, capability tagging, binary triage, call graphs,
   and structured C-like pseudocode lifting for x86-64 and ARM64.
   First-party C99, zero external dependencies. */
#include "scalpel_intel.h"
#include "scalpel_chronicle.h"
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
    if (ci_contains(name, "writeprocessmemory") || ci_contains(name, "createremotethread") ||
        ci_contains(name, "ntcreatethreadex") || ci_contains(name, "rtlcreateuserthread") ||
        ci_contains(name, "ntmapviewofsection") || ci_contains(name, "ntunmapviewofsection") ||
        ci_contains(name, "setthreadcontext") || ci_contains(name, "virtualallocex") ||
        ci_contains(name, "task_for_pid") || ci_contains(name, "mach_vm_protect"))
        c |= CAP_INJECT;
    if (ci_contains(name, "regsetvalue") || ci_contains(name, "regcreatekey") ||
        ci_contains(name, "createservice") || ci_contains(name, "openscmanager") ||
        ci_contains(name, "schtasks") || ci_contains(name, "launchagent"))
        c |= CAP_PERSIST;
    if (ci_contains(name, "adjusttokenprivileges") || ci_contains(name, "lookupprivilege") ||
        ci_contains(name, "rtladjustprivilege") || ci_contains(name, "setuid") ||
        ci_contains(name, "chown") || ci_contains(name, "chmod"))
        c |= CAP_PRIVILEGE;
    if (ci_contains(name, "mutex") || ci_contains(name, "criticalsection") ||
        ci_contains(name, "rwlock") || ci_contains(name, "spin_lock") ||
        ci_contains(name, "sem_wait") || ci_contains(name, "semaphore") ||
        ci_contains(name, "srwlock") || ci_contains(name, "unfair_lock"))
        c |= CAP_SYNC;
    if (ci_contains(name, "strcpy") || ci_contains(name, "strcat") ||
        ci_contains(name, "sprintf") || ci_contains(name, "vsprintf") ||
        !strcmp(name, "gets") || !strcmp(name, "_gets"))
        c |= CAP_VULN_SINK;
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
        { CAP_INJECT,     "inject" },
        { CAP_PERSIST,    "persist" },
        { CAP_PRIVILEGE,  "privilege" },
        { CAP_SYNC,       "sync/lock" },
        { CAP_VULN_SINK,  "vuln-sink" },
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
    bool arg_written[6];
    int xor_count = 0, rot_count = 0;
    if (!ctx || !ctx->bin || !ctx->bin->data || !fn || !out) return false;
    memset(out, 0, sizeof *out);
    memset(arg_used, 0, sizeof arg_used);
    memset(arg_written, 0, sizeof arg_written);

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
            /* Read-before-write argument register usage heuristic in first 16 insns */
            if (guard <= 16) {
                static const char *const A64R[6] = { "x0", "x1", "x2", "x3", "x4", "x5" };
                static const char *const A64W[6] = { "w0", "w1", "w2", "w3", "w4", "w5" };
                static const char *const X64R[6] = { "rdi", "rsi", "rdx", "rcx", "r8", "r9" };
                static const char *const X32R[6] = { "edi", "esi", "edx", "ecx", "r8d", "r9d" };
                static const char *const W64R[6] = { "rcx", "rdx", "r8", "r9", "", "" };
                static const char *const W32R[6] = { "ecx", "edx", "r8d", "r9d", "", "" };
                bool is_a64 = (ctx->bin->arch == ARCH_ARM64);
                bool is_win = (ctx->bin->format == BIN_PE32 || ctx->bin->format == BIN_PE64);
                const char *const *R64 = is_a64 ? A64R : (is_win ? W64R : X64R);
                const char *const *R32 = is_a64 ? A64W : (is_win ? W32R : X32R);
                const char *comma = strchr(ins.operands, ',');
                int k;
                if (comma) {
                    size_t dst_len = (size_t)(comma - ins.operands);
                    for (k = 0; k < 6 && R64[k][0]; k++) {
                        if (!arg_written[k] && (strstr(comma + 1, R64[k]) || strstr(comma + 1, R32[k])))
                            arg_used[k] = true;
                    }
                    if (!strcmp(ins.mnemonic, "cmp") || !strcmp(ins.mnemonic, "test") || !strcmp(ins.mnemonic, "tst")) {
                        for (k = 0; k < 6 && R64[k][0]; k++) {
                            if (!arg_written[k] && (strstr(ins.operands, R64[k]) || strstr(ins.operands, R32[k])))
                                arg_used[k] = true;
                        }
                    } else if (!strcmp(ins.mnemonic, "mov") || !strcmp(ins.mnemonic, "movz") ||
                               !strcmp(ins.mnemonic, "lea") || !strcmp(ins.mnemonic, "xor") ||
                               !strcmp(ins.mnemonic, "eor") || !strcmp(ins.mnemonic, "ldr") ||
                               !strcmp(ins.mnemonic, "adr") || !strcmp(ins.mnemonic, "adrp")) {
                        for (k = 0; k < 6 && R64[k][0]; k++) {
                            size_t r1l = strlen(R64[k]), r2l = strlen(R32[k]);
                            if ((dst_len == r1l && !strncmp(ins.operands, R64[k], r1l)) ||
                                (dst_len == r2l && !strncmp(ins.operands, R32[k], r2l))) {
                                /* xor reg, reg overwrites without reading incoming value */
                                if ((!strcmp(ins.mnemonic, "xor") || !strcmp(ins.mnemonic, "eor")) &&
                                    !strncmp(ins.operands, comma + 2, dst_len))
                                    arg_used[k] = false;
                                arg_written[k] = true;
                            }
                        }
                    }
                } else if (!strcmp(ins.mnemonic, "cbz") || !strcmp(ins.mnemonic, "cbnz")) {
                    for (k = 0; k < 6 && R64[k][0]; k++)
                        if (!arg_written[k] && (strstr(ins.operands, R64[k]) || strstr(ins.operands, R32[k])))
                            arg_used[k] = true;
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
        if (out->caps & CAP_INJECT) s += 22;
        if (out->caps & CAP_VULN_SINK) s += 18;
        if (out->caps & CAP_PERSIST) s += 14;
        if (out->caps & CAP_PRIVILEGE) s += 12;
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

static const char *find_deobf_str_at(const IntelCtx *ctx, size_t off, uint64_t va) {
    int i;
    if (!ctx || !ctx->deobf || !ctx->deobf_ran) return NULL;
    for (i = 0; i < ctx->deobf->nstrs; i++) {
        const DecodedString *ds = &ctx->deobf->strs[i];
        if ((off && ds->off == off) || (va && ds->va == va))
            return ds->text;
    }
    return NULL;
}

static int arg_reg_slot(const BinaryFile *bin, const char *op) {
    if (!bin || !op || !op[0]) return -1;
    if (bin->arch == ARCH_ARM64) {
        if (!strcmp(op, "x0") || !strcmp(op, "w0")) return 0;
        if (!strcmp(op, "x1") || !strcmp(op, "w1")) return 1;
        if (!strcmp(op, "x2") || !strcmp(op, "w2")) return 2;
        if (!strcmp(op, "x3") || !strcmp(op, "w3")) return 3;
        if (!strcmp(op, "x4") || !strcmp(op, "w4")) return 4;
        if (!strcmp(op, "x5") || !strcmp(op, "w5")) return 5;
        return -1;
    }
    if (bin->format == BIN_PE32 || bin->format == BIN_PE64) {
        if (!strcmp(op, "rcx") || !strcmp(op, "ecx")) return 0;
        if (!strcmp(op, "rdx") || !strcmp(op, "edx")) return 1;
        if (!strcmp(op, "r8")  || !strcmp(op, "r8d")) return 2;
        if (!strcmp(op, "r9")  || !strcmp(op, "r9d")) return 3;
        return -1;
    }
    if (!strcmp(op, "rdi") || !strcmp(op, "edi")) return 0;
    if (!strcmp(op, "rsi") || !strcmp(op, "esi")) return 1;
    if (!strcmp(op, "rdx") || !strcmp(op, "edx")) return 2;
    if (!strcmp(op, "rcx") || !strcmp(op, "ecx")) return 3;
    if (!strcmp(op, "r8")  || !strcmp(op, "r8d")) return 4;
    if (!strcmp(op, "r9")  || !strcmp(op, "r9d")) return 5;
    return -1;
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
    if (fi.ncallers > 0) {
        char cn[64];
        po_printf(&po, "    /* called by:");
        for (bi = 0; bi < fi.ncallers && bi < 4; bi++) {
            intel_resolve_name(ctx, fi.callers[bi], cn, sizeof cn);
            po_printf(&po, "%s %s", bi ? "," : "", cn);
        }
        po_printf(&po, " */\n");
    }

    ncfg = cfg_build(ctx->bin, fn->addr, fsize, &cfg);
    if (ncfg <= 0 || !cfg) {
        po_printf(&po, "    /* unable to construct CFG for this address range */\n}\n");
        free(cfg);
        return po.len;
    }

    /* Pre-scan stack variables (var_X) used across the function and declare them cleanly. */
    {
        uint64_t vars[32];
        int nvars = 0, vi;
        for (bi = 0; bi < ncfg && nvars < 32; bi++) {
            size_t soff = cfg[bi].off;
            uint64_t sva = cfg[bi].va;
            for (li = 0; li < cfg[bi].ninsn && nvars < 32; li++) {
                Insn sins;
                int st = disasm_at(ctx->bin, soff, sva, &sins);
                const char *pm;
                if (st < 1) st = 1;
                pm = strstr(sins.operands, "[rbp-");
                if (!pm) pm = strstr(sins.operands, "[rbp - ");
                if (pm) {
                    const char *minus = strchr(pm, '-');
                    uint64_t d = 0;
                    if (minus && parse_u64_token(minus + 1, &d) && d > 0 && d <= 0x10000)
                        u64_list_push(vars, &nvars, 32, d);
                }
                soff += (size_t)st;
                sva += (uint64_t)st;
            }
        }
        if (nvars > 0) {
            po_printf(&po, "    int64_t ");
            for (vi = 0; vi < nvars; vi++)
                po_printf(&po, "%svar_%llx", vi ? ", " : "", (unsigned long long)vars[vi]);
            po_printf(&po, ";\n");
        }
    }

    is_loop_hdr = (bool *)calloc((size_t)ncfg, sizeof(bool));
    has_label = (bool *)calloc((size_t)ncfg, sizeof(bool));
    {
        bool *in_if_close = (bool *)calloc((size_t)ncfg, sizeof(bool));
        int *indeg = (int *)calloc((size_t)ncfg, sizeof(int));
        bool *is_skip_hdr = (bool *)calloc((size_t)ncfg, sizeof(bool));
        int cur_indent = 4;
        if (is_loop_hdr && has_label && indeg) {
            for (bi = 0; bi < ncfg; bi++) {
                int s1 = cfg[bi].succ1, s2 = cfg[bi].succ2;
                if (s1 >= 0 && s1 < ncfg && cfg[bi].edge1_kind == EDGE_BRANCH) {
                    indeg[s1]++;
                    has_label[s1] = true;
                    if (s1 <= bi) is_loop_hdr[s1] = true;
                }
                if (s2 >= 0 && s2 < ncfg) {
                    if (s2 != bi + 1) has_label[s2] = true;
                    indeg[s2]++;
                }
            }
            /* Identify clean single-block forward if-skip patterns:
               blk[bi] ends in JCC skipping bi+1 directly to bi+2, and bi+1 falls into bi+2
               with indeg == 1 (only entered from bi). */
            if (is_skip_hdr && in_if_close) {
                for (bi = 0; bi + 2 < ncfg; bi++) {
                    if (cfg[bi].term == TERM_JCC && cfg[bi].succ1 == bi + 2 &&
                        cfg[bi].succ2 == bi + 1 && indeg[bi + 1] == 1 &&
                        (cfg[bi + 1].term == TERM_FALL || cfg[bi + 1].term == TERM_RET) &&
                        !is_loop_hdr[bi + 1]) {
                        is_skip_hdr[bi] = true;
                        in_if_close[bi + 2] = true;
                        if (indeg[bi + 2] == 2) has_label[bi + 2] = false;
                    }
                }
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
        char arg_vals[6][96];
        bool arg_set[6];
        last_cmp_lhs[0] = last_cmp_rhs[0] = '\0';
        memset(adrp_page, 0, sizeof adrp_page);
        memset(adrp_ok, 0, sizeof adrp_ok);
        memset(arg_vals, 0, sizeof arg_vals);
        memset(arg_set, 0, sizeof arg_set);

        if (in_if_close && in_if_close[bi] && cur_indent >= 8) {
            cur_indent -= 4;
            po_printf(&po, "    }\n");
        }
        if (bi > 0 && has_label && has_label[bi]) {
            po_printf(&po, "\nloc_%llx:%s\n", (unsigned long long)blk->va,
                      (is_loop_hdr && is_loop_hdr[bi]) ? "  /* loop header */" : "");
        }
        (void)cur_indent;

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
            {
                const char *ds = find_deobf_str_at(ctx, coff, 0);
                if (ds && ds[0]) {
                    size_t nl = strlen(note);
                    snprintf(note + nl, sizeof note - nl, " /* decoded: \"%.48s\" */", ds);
                }
            }
            /* Annotate well-known crypto/hash/VM magic constants inline. */
            if (op2[0] == '0' && op2[1] == 'x') {
                uint64_t mv = 0;
                if (parse_u64_token(op2, &mv) && mv <= 0xffffffffULL) {
                    const char *mcat = NULL;
                    const char *mname = intel_lookup_magic_const((uint32_t)mv, &mcat);
                    if (mname) {
                        size_t nl = strlen(note);
                        snprintf(note + nl, sizeof note - nl, " /* magic: %s */", mname);
                    }
                }
            } else if (op3[0] == '0' && op3[1] == 'x') {
                uint64_t mv = 0;
                if (parse_u64_token(op3, &mv) && mv <= 0xffffffffULL) {
                    const char *mcat = NULL;
                    const char *mname = intel_lookup_magic_const((uint32_t)mv, &mcat);
                    if (mname) {
                        size_t nl = strlen(note);
                        snprintf(note + nl, sizeof note - nl, " /* magic: %s */", mname);
                    }
                }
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
                            int as = arg_reg_slot(ctx->bin, p1);
                            if (si >= 0) {
                                if (as >= 0) { snprintf(arg_vals[as], sizeof arg_vals[0], "\"%.72s\"", ctx->strings[si].text); arg_set[as] = true; }
                                po_printf(&po, "    %s = \"%s\";%s\n", p1, ctx->strings[si].text, note);
                                coff += (size_t)step; cva += (uint64_t)step;
                                continue;
                            } else {
                                char rname[96];
                                const char *dstr = find_deobf_str_at(ctx, 0, ref_va);
                                intel_resolve_name(ctx, ref_va, rname, sizeof rname);
                                if (dstr) {
                                    size_t nl = strlen(note);
                                    snprintf(note + nl, sizeof note - nl, " /* decoded: \"%.48s\" */", dstr);
                                    if (as >= 0) { snprintf(arg_vals[as], sizeof arg_vals[0], "\"%.72s\"", dstr); arg_set[as] = true; }
                                } else if (as >= 0) {
                                    snprintf(arg_vals[as], sizeof arg_vals[0], "&%s", rname); arg_set[as] = true;
                                }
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
                    const char *dstr = (si < 0) ? find_deobf_str_at(ctx, 0, ref_va) : NULL;
                    if (si >= 0 && (!strcmp(ins.mnemonic, "lea") || !strcmp(ins.mnemonic, "adr") ||
                                    !strcmp(ins.mnemonic, "mov") || !strcmp(ins.mnemonic, "ldr"))) {
                        int as = arg_reg_slot(ctx->bin, p1);
                        if (as >= 0) { snprintf(arg_vals[as], sizeof arg_vals[0], "\"%.72s\"", ctx->strings[si].text); arg_set[as] = true; }
                        po_printf(&po, "    %s = \"%s\";%s\n", p1, ctx->strings[si].text, note);
                        coff += (size_t)step; cva += (uint64_t)step;
                        continue;
                    }
                    if (dstr && (!strcmp(ins.mnemonic, "lea") || !strcmp(ins.mnemonic, "adr") ||
                                 !strcmp(ins.mnemonic, "mov") || !strcmp(ins.mnemonic, "ldr"))) {
                        int as = arg_reg_slot(ctx->bin, p1);
                        if (as >= 0) { snprintf(arg_vals[as], sizeof arg_vals[0], "\"%.72s\"", dstr); arg_set[as] = true; }
                        po_printf(&po, "    %s = /* decoded */ \"%s\";%s\n", p1, dstr, note);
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
                char target[128], call_args[320];
                const char *rreg = (ctx->bin->arch == ARCH_ARM64) ? "x0" : "rax";
                int last_a = -1, ai;
                call_args[0] = '\0';
                for (ai = 5; ai >= 0; ai--) { if (arg_set[ai]) { last_a = ai; break; } }
                if (last_a >= 0) {
                    size_t cp = 0;
                    for (ai = 0; ai <= last_a && cp + 4 < sizeof call_args; ai++) {
                        const char *av = arg_set[ai] ? arg_vals[ai] : "?";
                        int w = snprintf(call_args + cp, sizeof call_args - cp, "%s%s", ai ? ", " : "", av);
                        if (w > 0) cp += (size_t)w < sizeof call_args - cp ? (size_t)w : sizeof call_args - cp - 1;
                    }
                }
                if (ins.has_target) intel_resolve_name(ctx, ins.target, target, sizeof target);
                else if (ins.has_ref) intel_resolve_name(ctx, ins.ref, target, sizeof target);
                else snprintf(target, sizeof target, "(%s)", p1);
                po_printf(&po, "    %s = %s(%s);%s\n", rreg, target, call_args, note);
                have_cmp = false;
                memset(arg_set, 0, sizeof arg_set);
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
                bool is_skip = (is_skip_hdr && is_skip_hdr[bi] && li == blk->ninsn - 1);
                if (is_skip) {
                    const char *inv = !strcmp(ins.mnemonic, "cbz") ? "!=" : "==";
                    po_printf(&po, "    if (%s %s 0) {%s\n", p1, inv, note);
                    cur_indent += 4;
                } else {
                    const char *op = !strcmp(ins.mnemonic, "cbz") ? "==" : "!=";
                    po_printf(&po, "    if (%s %s 0) goto loc_%llx;%s\n",
                              p1, op, (unsigned long long)ins.target, note);
                }
            } else if (!strcmp(ins.mnemonic, "tbz") || !strcmp(ins.mnemonic, "tbnz")) {
                bool is_skip = (is_skip_hdr && is_skip_hdr[bi] && li == blk->ninsn - 1);
                if (is_skip) {
                    const char *inv = !strcmp(ins.mnemonic, "tbz") ? "!= 0" : "== 0";
                    po_printf(&po, "    if ((%s >> %s) & 1 %s) {%s\n", p1, p2, inv, note);
                    cur_indent += 4;
                } else {
                    const char *op = !strcmp(ins.mnemonic, "tbz") ? "== 0" : "!= 0";
                    po_printf(&po, "    if ((%s >> %s) & 1 %s) goto loc_%llx;%s\n",
                              p1, p2, op, (unsigned long long)ins.target, note);
                }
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
                    bool is_skip = (is_skip_hdr && is_skip_hdr[bi] && li == blk->ninsn - 1);
                    if (is_skip && have_cmp) {
                        const char *inv = !strcmp(cop, "==") ? "!="
                                        : !strcmp(cop, "!=") ? "=="
                                        : !strcmp(cop, "<")  ? ">="
                                        : !strcmp(cop, "<=") ? ">"
                                        : !strcmp(cop, ">")  ? "<="
                                        : !strcmp(cop, ">=") ? "<" : cop;
                        if (last_was_test && !strcmp(last_cmp_lhs, last_cmp_rhs))
                            po_printf(&po, "    if (%s %s 0) {%s\n", last_cmp_lhs, inv, note);
                        else if (last_was_test)
                            po_printf(&po, "    if ((%s & %s) %s 0) {%s\n", last_cmp_lhs, last_cmp_rhs, inv, note);
                        else
                            po_printf(&po, "    if (%s %s %s) {%s\n", last_cmp_lhs, inv, last_cmp_rhs, note);
                        cur_indent += 4;
                    } else if (have_cmp) {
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
            } else if (!strcmp(ins.mnemonic, "xor") || !strcmp(ins.mnemonic, "eor") ||
                       !strcmp(ins.mnemonic, "xorps") || !strcmp(ins.mnemonic, "pxor")) {
                int as = arg_reg_slot(ctx->bin, p1);
                if (!op3[0] && !strcmp(p1, p2)) {
                    if (as >= 0) { snprintf(arg_vals[as], sizeof arg_vals[0], "0"); arg_set[as] = true; }
                    po_printf(&po, "    %s = 0;%s\n", p1, note);
                } else if (op3[0]) {
                    if (as >= 0) arg_set[as] = false;
                    po_printf(&po, "    %s = %s ^ %s;%s\n", p1, p2, p3, note);
                } else {
                    if (as >= 0) arg_set[as] = false;
                    po_printf(&po, "    %s ^= %s;%s\n", p1, p2, note);
                }
            } else if (!strcmp(ins.mnemonic, "mov") || !strcmp(ins.mnemonic, "movabs") ||
                       !strcmp(ins.mnemonic, "movzx") || !strcmp(ins.mnemonic, "movsx") ||
                       !strcmp(ins.mnemonic, "movsxd") || !strcmp(ins.mnemonic, "movz") ||
                       !strcmp(ins.mnemonic, "movk") || !strcmp(ins.mnemonic, "movn") ||
                       !strcmp(ins.mnemonic, "movdqa") || !strcmp(ins.mnemonic, "movdqu") ||
                       !strcmp(ins.mnemonic, "movups") || !strcmp(ins.mnemonic, "movaps") ||
                       !strcmp(ins.mnemonic, "ldr") || !strcmp(ins.mnemonic, "ldrb") ||
                       !strcmp(ins.mnemonic, "ldrh") || !strcmp(ins.mnemonic, "ldur") ||
                       !strcmp(ins.mnemonic, "ldrsw")) {
                int as = arg_reg_slot(ctx->bin, p1);
                if (as >= 0) {
                    if (!strcmp(ins.mnemonic, "movn")) snprintf(arg_vals[as], sizeof arg_vals[0], "~%s", p2);
                    else snprintf(arg_vals[as], sizeof arg_vals[0], "%.72s", p2);
                    arg_set[as] = true;
                }
                if (!strcmp(ins.mnemonic, "movk")) po_printf(&po, "    %s |= (%s << %s);%s\n", p1, p2, p3[0] ? p3 : "0", note);
                else if (!strcmp(ins.mnemonic, "movn")) po_printf(&po, "    %s = ~%s;%s\n", p1, p2, note);
                else po_printf(&po, "    %s = %s;%s\n", p1, p2, note);
            } else if (!strcmp(ins.mnemonic, "str") || !strcmp(ins.mnemonic, "strb") ||
                       !strcmp(ins.mnemonic, "strh") || !strcmp(ins.mnemonic, "stur")) {
                po_printf(&po, "    *%s = %s;%s\n", p2, p1, note);
            } else if (!strcmp(ins.mnemonic, "stp")) {
                po_printf(&po, "    store_pair(%s, %s, %s);%s\n", p3, p1, p2, note);
            } else if (!strcmp(ins.mnemonic, "ldp")) {
                po_printf(&po, "    load_pair(%s, %s, %s);%s\n", p1, p2, p3, note);
            } else if (!strcmp(ins.mnemonic, "lea")) {
                int as = arg_reg_slot(ctx->bin, p1);
                if (as >= 0) { snprintf(arg_vals[as], sizeof arg_vals[0], "&(%.64s)", p2); arg_set[as] = true; }
                po_printf(&po, "    %s = &(%s);%s\n", p1, p2, note);
            } else if (!strncmp(ins.mnemonic, "cmov", 4)) {
                po_printf(&po, "    if (cond_%s) %s = %s;%s\n", ins.mnemonic + 4, p1, p2, note);
            } else if (!strcmp(ins.mnemonic, "csel")) {
                po_printf(&po, "    %s = cond_%s ? %s : %s;%s\n", p1, op3[0] ? op3 : "?", p2, p3, note);
            } else if (!strcmp(ins.mnemonic, "cset")) {
                po_printf(&po, "    %s = (cond_%s);%s\n", p1, p2, note);
            } else if (!strncmp(ins.mnemonic, "set", 3) && ins.mnemonic[3]) {
                po_printf(&po, "    %s = (cond_%s);%s\n", p1, ins.mnemonic + 3, note);
            } else if (!strcmp(ins.mnemonic, "bswap")) {
                po_printf(&po, "    %s = bswap(%s);%s\n", p1, p1, note);
            } else if (!strcmp(ins.mnemonic, "rol") || !strcmp(ins.mnemonic, "ror")) {
                po_printf(&po, "    %s = %s(%s, %s);%s\n", p1, ins.mnemonic, p1, p2, note);
            } else if (!strcmp(ins.mnemonic, "madd")) {
                po_printf(&po, "    %s = (%s * %s) + ?;%s\n", p1, p2, p3, note);
            } else if (!strcmp(ins.mnemonic, "cdqe") || !strcmp(ins.mnemonic, "cqo") || !strcmp(ins.mnemonic, "cdq")) {
                po_printf(&po, "    /* %s sign-extend */%s\n", ins.mnemonic, note);
            } else if (strstr(ins.text, "rep movs")) {
                po_printf(&po, "    memcpy(rdi, rsi, rcx);%s\n", note);
            } else if (strstr(ins.text, "rep stos")) {
                po_printf(&po, "    memset(rdi, al, rcx);%s\n", note);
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
    free(in_if_close);
    free(indeg);
    free(is_skip_hdr);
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

    /* PIE / ASLR + RELRO heuristic */
    if (b->format == BIN_MACHO64 || b->format == BIN_MACHO32 || b->format == BIN_FAT)
        out->has_pie = true;
    else if ((b->format == BIN_ELF64 || b->format == BIN_ELF32) && b->len >= 56) {
        uint16_t e_type = (uint16_t)(b->data[16] | ((uint16_t)b->data[17] << 8));
        bool le = b->little_endian;
        out->has_pie = (e_type == 3); /* ET_DYN */
        if (b->format == BIN_ELF64 && b->len >= 64) {
            uint64_t phoff = 0, dyn_off = 0, dyn_sz = 0;
            uint16_t phentsz = (uint16_t)(b->data[54] | ((uint16_t)b->data[55] << 8));
            uint16_t phnum = (uint16_t)(b->data[56] | ((uint16_t)b->data[57] << 8));
            int pi, k;
            for (k = 0; k < 8; k++) phoff |= (uint64_t)b->data[32 + k] << (k * 8);
            if (phentsz >= 56 && phnum <= 64 && le) {
                for (pi = 0; pi < phnum; pi++) {
                    size_t o = (size_t)(phoff + (uint64_t)pi * phentsz);
                    uint32_t pt;
                    if (o + 56 > b->len) break;
                    pt = (uint32_t)b->data[o] | ((uint32_t)b->data[o+1]<<8) | ((uint32_t)b->data[o+2]<<16) | ((uint32_t)b->data[o+3]<<24);
                    if (pt == 0x6474e552u) out->has_relro = true; /* PT_GNU_RELRO */
                    else if (pt == 0x6474e551u) { /* PT_GNU_STACK */
                        uint32_t pf = (uint32_t)b->data[o+4] | ((uint32_t)b->data[o+5]<<8) | ((uint32_t)b->data[o+6]<<16) | ((uint32_t)b->data[o+7]<<24);
                        if (pf & 1u) { out->elf_exec_stack = true; out->has_nx = false; }
                    }
                    else if (pt == 2u) { /* PT_DYNAMIC */
                        dyn_off = 0; dyn_sz = 0;
                        for (k = 0; k < 8; k++) dyn_off |= (uint64_t)b->data[o + 8 + k] << (k * 8);
                        for (k = 0; k < 8; k++) dyn_sz |= (uint64_t)b->data[o + 32 + k] << (k * 8);
                    }
                }
                if (out->has_relro && dyn_off < b->len && dyn_sz <= b->len - dyn_off) {
                    size_t di;
                    for (di = (size_t)dyn_off; di + 16 <= (size_t)(dyn_off + dyn_sz); di += 16) {
                        uint64_t tag = 0, val = 0;
                        for (k = 0; k < 8; k++) tag |= (uint64_t)b->data[di + k] << (k * 8);
                        for (k = 0; k < 8; k++) val |= (uint64_t)b->data[di + 8 + k] << (k * 8);
                        if (tag == 0) break;
                        if (tag == 24 /* DT_BIND_NOW */ || (tag == 30 /* DT_FLAGS */ && (val & 8u)) ||
                            (tag == 0x6ffffffbu /* DT_FLAGS_1 */ && (val & 1u)))
                            out->has_full_relro = true;
                    }
                }
            }
        }
    } else if (b->format == BIN_PE64 || b->format == BIN_PE32) {
        out->has_pie = (b->image_base >= 0x100000000ULL);
        if (b->len >= 0x44) {
            uint32_t pe = (uint32_t)b->data[0x3c] | ((uint32_t)b->data[0x3d]<<8) |
                          ((uint32_t)b->data[0x3e]<<16) | ((uint32_t)b->data[0x3f]<<24);
            if (pe + 24 + 72 <= b->len && !memcmp(b->data + pe, "PE\0\0", 4)) {
                size_t coff = pe + 4, opt = pe + 24;
                out->pe_timestamp = (uint32_t)b->data[coff + 4] | ((uint32_t)b->data[coff + 5]<<8) |
                                    ((uint32_t)b->data[coff + 6]<<16) | ((uint32_t)b->data[coff + 7]<<24);
                out->pe_dll_chars = (uint16_t)(b->data[opt + 70] | ((uint16_t)b->data[opt + 71]<<8));
                out->has_pie = (out->pe_dll_chars & 0x0040u) != 0; /* IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE */
                out->has_nx  = (out->pe_dll_chars & 0x0100u) != 0; /* IMAGE_DLLCHARACTERISTICS_NX_COMPAT */
                out->has_cfg = (out->pe_dll_chars & 0x4000u) != 0; /* IMAGE_DLLCHARACTERISTICS_GUARD_CF */
            }
        }
    }

    /* Entry-point anomaly & CET check */
    if (b->entry) {
        const BinSection *es = binary_section_at_va(b, b->entry);
        size_t eoff = 0;
        if (!es || !(es->flags & BIN_SEC_EXEC)) out->entry_anomaly = true;
        if (binary_va_to_off(b, b->entry, &eoff) && eoff + 4 <= b->len &&
            b->data[eoff] == 0xF3 && b->data[eoff + 1] == 0x0F &&
            b->data[eoff + 2] == 0x1E && b->data[eoff + 3] == 0xFA)
            out->has_cet = true;
    }

    /* Sections: RWX, high-entropy, constructors/TLS, packer hints, compiler .comment, overlay */
    {
        uint64_t max_sec_end = 0;
        for (i = 0; i < b->nsec; i++) {
            const BinSection *s = &b->secs[i];
            if (s->file_size > 0 && s->file_off <= (uint64_t)b->len) {
                uint64_t end = s->file_off + s->file_size;
                if (end <= (uint64_t)b->len && end > max_sec_end) max_sec_end = end;
            }
            if (!out->compiler_hint[0] && !strcmp(s->name, ".comment") &&
                s->file_size > 0 && s->file_off < (uint64_t)b->len) {
                size_t cl = (size_t)(s->file_size < 63 ? s->file_size : 63), k, o = 0;
                if (cl > b->len - (size_t)s->file_off) cl = b->len - (size_t)s->file_off;
                for (k = 0; k < cl; k++) {
                    uint8_t ch = b->data[s->file_off + k];
                    if (ch >= 32 && ch < 127) out->compiler_hint[o++] = (char)ch;
                    else if (o > 0 && ch == 0) break;
                }
                out->compiler_hint[o] = '\0';
            }
            if ((s->flags & BIN_SEC_WRITE) && (s->flags & BIN_SEC_EXEC)) {
                out->rwx_sections++;
                out->has_nx = false;
            }
            if (strstr(s->name, "init_array") || strstr(s->name, ".ctors") ||
                strstr(s->name, "__mod_init_func") || strstr(s->name, ".CRT$XC") ||
                strstr(s->name, ".tls"))
                out->init_count++;
            if (!out->packer_hint[0]) {
                if (strstr(s->name, "UPX")) snprintf(out->packer_hint, sizeof out->packer_hint, "UPX");
                else if (strstr(s->name, ".vmp")) snprintf(out->packer_hint, sizeof out->packer_hint, "VMProtect");
                else if (strstr(s->name, "themida") || strstr(s->name, ".winlice")) snprintf(out->packer_hint, sizeof out->packer_hint, "Themida");
                else if (strstr(s->name, ".enigma")) snprintf(out->packer_hint, sizeof out->packer_hint, "Enigma");
                else if (strstr(s->name, ".aspack") || strstr(s->name, ".adata")) snprintf(out->packer_hint, sizeof out->packer_hint, "ASPack");
                else if (strstr(s->name, ".MPRESS")) snprintf(out->packer_hint, sizeof out->packer_hint, "MPRESS");
                else if (strstr(s->name, ".ndata")) snprintf(out->packer_hint, sizeof out->packer_hint, "NSIS/Installer");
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
        /* Account for ELF section/program header tables and Authenticode/code signatures
           so standard format metadata at EOF is never misreported as a trailing overlay. */
        if ((b->format == BIN_ELF64 || b->format == BIN_ELF32) && b->len >= 64) {
            bool le = b->little_endian;
            uint64_t shoff = 0, phoff = 0, end_tbl;
            uint16_t shent = 0, shnum = 0, phent = 0, phnum = 0;
            int k;
            if (b->format == BIN_ELF64 && le) {
                for (k = 0; k < 8; k++) phoff |= (uint64_t)b->data[32 + k] << (k * 8);
                for (k = 0; k < 8; k++) shoff |= (uint64_t)b->data[40 + k] << (k * 8);
                phent = (uint16_t)(b->data[54] | ((uint16_t)b->data[55] << 8));
                phnum = (uint16_t)(b->data[56] | ((uint16_t)b->data[57] << 8));
                shent = (uint16_t)(b->data[58] | ((uint16_t)b->data[59] << 8));
                shnum = (uint16_t)(b->data[60] | ((uint16_t)b->data[61] << 8));
            } else if (b->format == BIN_ELF32 && le) {
                for (k = 0; k < 4; k++) phoff |= (uint64_t)b->data[28 + k] << (k * 8);
                for (k = 0; k < 4; k++) shoff |= (uint64_t)b->data[32 + k] << (k * 8);
                phent = (uint16_t)(b->data[42] | ((uint16_t)b->data[43] << 8));
                phnum = (uint16_t)(b->data[44] | ((uint16_t)b->data[45] << 8));
                shent = (uint16_t)(b->data[46] | ((uint16_t)b->data[47] << 8));
                shnum = (uint16_t)(b->data[48] | ((uint16_t)b->data[49] << 8));
            }
            if (shoff && shent && shnum) {
                end_tbl = shoff + (uint64_t)shnum * shent;
                if (end_tbl <= (uint64_t)b->len && end_tbl > max_sec_end) max_sec_end = end_tbl;
            }
            if (phoff && phent && phnum) {
                end_tbl = phoff + (uint64_t)phnum * phent;
                if (end_tbl <= (uint64_t)b->len && end_tbl > max_sec_end) max_sec_end = end_tbl;
            }
        }
        if (b->codesig_size > 0 && b->codesig_off <= (uint64_t)b->len) {
            uint64_t csend = b->codesig_off + b->codesig_size;
            if (csend <= (uint64_t)b->len && csend > max_sec_end) max_sec_end = csend;
        }
        /* Trailing appended overlay detection (common in droppers/PyInstaller/NSIS/configs) */
        if (b->format != BIN_RAW && max_sec_end > 0 && max_sec_end < (uint64_t)b->len &&
            (uint64_t)b->len - max_sec_end >= 16) {
            size_t ov_len = b->len - (size_t)max_sec_end;
            out->overlay_off = max_sec_end;
            out->overlay_size = (uint64_t)ov_len;
            out->overlay_entropy = shannon_entropy(b->data + max_sec_end, ov_len < 65536 ? ov_len : 65536);
        }
    }
    if (out->max_entropy >= 7.5 && out->avg_entropy >= 6.5) out->likely_packed = true;

    /* Symbols, mitigations (canary/fortify) & suspicious imports */
    for (i = 0; i < b->nsym; i++) {
        if (b->syms[i].defined && b->syms[i].type == 2) def_funcs++;
        if (b->syms[i].name[0]) {
            uint32_t c = classify_api_name(b->syms[i].name);
            if (strstr(b->syms[i].name, "stack_chk_fail") || strstr(b->syms[i].name, "security_cookie"))
                out->has_canary = true;
            if (strstr(b->syms[i].name, "_chk") &&
                (strstr(b->syms[i].name, "memcpy") || strstr(b->syms[i].name, "strcpy") ||
                 strstr(b->syms[i].name, "sprintf") || strstr(b->syms[i].name, "snprintf") ||
                 strstr(b->syms[i].name, "printf") || strstr(b->syms[i].name, "memmove")))
                out->has_fortify = true;
            if ((c & (CAP_ANTIDEBUG | CAP_EXEC | CAP_MEMORY | CAP_INJECT | CAP_PERSIST |
                      CAP_PRIVILEGE | CAP_VULN_SINK | CAP_CRYPTO | CAP_NETWORK)) &&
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

    /* First-party import capability hash (SHA-256 of concatenated undefined/import names) */
    {
        size_t ih_cap = 4096, ih_len = 0;
        char *ih_buf = (char *)malloc(ih_cap);
        if (ih_buf) {
            for (i = 0; i < b->nsym && ih_len + 100 < ih_cap; i++) {
                if ((!b->syms[i].defined || strchr(b->syms[i].name, '!')) && b->syms[i].name[0]) {
                    size_t k, nl = strlen(b->syms[i].name);
                    if (ih_len > 0) ih_buf[ih_len++] = ',';
                    for (k = 0; k < nl && ih_len + 1 < ih_cap; k++)
                        ih_buf[ih_len++] = (char)tolower((unsigned char)b->syms[i].name[k]);
                }
            }
            if (ih_len > 0) chron_sha256_hex(ih_buf, ih_len, out->import_hash);
            free(ih_buf);
        }
    }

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

/* ---------------- magic constants catalog & scanner ---------------- */
const char *intel_lookup_magic_const(uint32_t val, const char **out_cat) {
    static const struct { uint32_t v; const char *name; const char *cat; } MAGIC[] = {
        { 0x9e3779b9u, "TEA/XTEA golden-ratio delta", "crypto" },
        { 0x6a09e667u, "SHA-256 H0 / BLAKE2s IV0",    "hash" },
        { 0xbb67ae85u, "SHA-256 H1",                  "hash" },
        { 0x3c6ef372u, "SHA-256 H2",                  "hash" },
        { 0xa54ff53au, "SHA-256 H3",                  "hash" },
        { 0x428a2f98u, "SHA-256 round K0",            "hash" },
        { 0x67452301u, "MD5/SHA-1 H0",                "hash" },
        { 0xefcdab89u, "MD5/SHA-1 H1",                "hash" },
        { 0x5a827999u, "SHA-1 round K0",              "hash" },
        { 0x6ed9eba1u, "SHA-1 round K1",              "hash" },
        { 0x811c9dc5u, "FNV-1a 32-bit offset basis",  "hash" },
        { 0x01000193u, "FNV-1a 32-bit prime",         "hash" },
        { 0xedb88320u, "CRC32 IEEE reflected poly",   "hash" },
        { 0x04c11db7u, "CRC32 IEEE normal poly",      "hash" },
        { 0x61707865u, "ChaCha20/Salsa20 \"expa\"",   "crypto" },
        { 0x3320646eu, "ChaCha20 \"nd 3\"",           "crypto" },
        { 0x79622d32u, "ChaCha20 \"2-by\"",           "crypto" },
        { 0x6b206574u, "ChaCha20 \"te k\"",           "crypto" },
        { 0xcc9e2d51u, "Murmur3_32 c1",               "hash" },
        { 0x1b873593u, "Murmur3_32 c2",               "hash" },
        { 0x9e3779b1u, "xxHash32 PRIME32_1",          "hash" },
        { 0x85ebca77u, "xxHash32 PRIME32_2",          "hash" },
        { 0x564d5868u, "VMware backdoor 'VMXh'",      "vm" },
        { 0xdeadbeefu, "Debug sentinel 0xdeadbeef",   "debug" },
        { 0xcafebabeu, "Java class / Fat Mach-O",     "protocol" }
    };
    size_t i;
    for (i = 0; i < sizeof MAGIC / sizeof MAGIC[0]; i++) {
        if (MAGIC[i].v == val) {
            if (out_cat) *out_cat = MAGIC[i].cat;
            return MAGIC[i].name;
        }
    }
    return NULL;
}

int intel_scan_magic_constants(const IntelCtx *ctx, MagicConstHit *out, int max_out) {
    const BinaryFile *b;
    int n = 0, si;
    size_t off;
    if (!ctx || !ctx->bin || !ctx->bin->data || !out || max_out <= 0) return 0;
    b = ctx->bin;

    /* 1. Scan raw 32-bit LE and BE values across non-empty sections (capped at 4 MB). */
    for (si = 0; si < b->nsec && n < max_out; si++) {
        const BinSection *s = &b->secs[si];
        size_t lo, hi;
        if (!s->file_size || s->file_off >= (uint64_t)b->len) continue;
        lo = (size_t)s->file_off;
        hi = s->file_size > (uint64_t)(b->len - lo) ? b->len : lo + (size_t)s->file_size;
        if (hi - lo > 4u * 1024u * 1024u) hi = lo + 4u * 1024u * 1024u;
        for (off = lo; off + 4 <= hi && n < max_out; off++) {
            uint32_t v = (uint32_t)b->data[off] | ((uint32_t)b->data[off + 1] << 8) |
                         ((uint32_t)b->data[off + 2] << 16) | ((uint32_t)b->data[off + 3] << 24);
            const char *cat = NULL, *nm = intel_lookup_magic_const(v, &cat);
            if (!nm) {
                uint32_t vbe = ((uint32_t)b->data[off] << 24) | ((uint32_t)b->data[off + 1] << 16) |
                               ((uint32_t)b->data[off + 2] << 8) | (uint32_t)b->data[off + 3];
                nm = intel_lookup_magic_const(vbe, &cat);
                if (nm) v = vbe;
            }
            if (nm) {
                uint64_t va = 0;
                const BinFunction *fn;
                int k, dup = 0;
                /* Dedup exact value within 16 bytes to avoid LE+BE double-report */
                for (k = 0; k < n; k++)
                    if (out[k].value == v && off >= out[k].off && off - out[k].off < 16) { dup = 1; break; }
                if (dup) { off += 3; continue; }
                binary_off_to_va(b, off, &va);
                fn = find_func_containing(ctx, va);
                out[n].value = v;
                out[n].off = off;
                out[n].va = va;
                out[n].func_va = fn ? fn->addr : 0;
                out[n].in_code = (s->flags & BIN_SEC_EXEC) != 0;
                out[n].name = nm;
                out[n].category = cat;
                n++;
                off += 3;
            }
        }
    }
    return n;
}

/* ---------------- recursive data-xref tracer ---------------- */
int intel_trace_data_xrefs(const IntelCtx *ctx, uint64_t data_va, uint64_t span,
                           int max_depth, DataXrefHop *out, int max_out) {
    uint64_t qfunc[128];
    int qdepth[128];
    int qh = 0, qt = 0, nhops = 0, i;
    XrefEdge buf[64];
    int n;
    if (!ctx || !ctx->edges || ctx->nedges <= 0 || !out || max_out <= 0 || !data_va) return 0;
    if (span == 0) span = 1;
    if (max_depth < 1) max_depth = 1;
    if (max_depth > 5) max_depth = 5;

    /* Depth 1: direct references to data_va..data_va+span */
    n = analysis_xrefs_to(ctx->edges, ctx->nedges, data_va, span, buf, 64);
    for (i = 0; i < n && i < 64 && nhops < max_out; i++) {
        const BinFunction *fn = find_func_containing(ctx, buf[i].from_va);
        uint64_t fva = fn ? fn->addr : 0;
        out[nhops].data_va = buf[i].to_va;
        out[nhops].ref_va = buf[i].from_va;
        out[nhops].func_va = fva;
        out[nhops].depth = 1;
        nhops++;
        if (fva && qt < 128) {
            int k, seen = 0;
            for (k = 0; k < qt; k++) if (qfunc[k] == fva) { seen = 1; break; }
            if (!seen) { qfunc[qt] = fva; qdepth[qt] = 1; qt++; }
        }
    }

    /* Depth 2..max_depth: transitive callers of those referencing functions */
    while (qh < qt && nhops < max_out) {
        uint64_t cur = qfunc[qh];
        int d = qdepth[qh++];
        if (d >= max_depth) continue;
        n = analysis_xrefs_to(ctx->edges, ctx->nedges, cur, 1, buf, 64);
        for (i = 0; i < n && i < 64 && nhops < max_out; i++) {
            const BinFunction *fn;
            uint64_t fva;
            int k, seen = 0;
            if (buf[i].kind != XREF_CALL && buf[i].kind != XREF_JMP) continue;
            fn = find_func_containing(ctx, buf[i].from_va);
            fva = fn ? fn->addr : 0;
            out[nhops].data_va = cur;
            out[nhops].ref_va = buf[i].from_va;
            out[nhops].func_va = fva;
            out[nhops].depth = d + 1;
            nhops++;
            if (fva && qt < 128) {
                for (k = 0; k < qt; k++) if (qfunc[k] == fva) { seen = 1; break; }
                if (!seen) { qfunc[qt] = fva; qdepth[qt] = d + 1; qt++; }
            }
        }
    }
    return nhops;
}
