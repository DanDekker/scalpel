/* scalpel_analysis.c - strings/entropy/functions/xrefs/search/index.
   Linear sweeps use the scalpel_disasm decoder over executable
   sections. All loops are bounded; hostile sizes cannot spin forever. */
#include "scalpel_analysis.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <math.h>

double shannon_entropy(const uint8_t *data, size_t len) {
    size_t hist[256];
    size_t i;
    double h = 0.0;
    if (!data || len == 0) return 0.0;
    memset(hist, 0, sizeof hist);
    for (i = 0; i < len; i++) hist[data[i]]++;
    for (i = 0; i < 256; i++) {
        if (hist[i]) {
            double p = (double)hist[i] / (double)len;
            h -= p * (log(p) / log(2.0));
        }
    }
    return h;
}

static bool is_print_byte(uint8_t c) { return c >= 32 && c < 127; }

static int cmp_string_off(const void *pa, const void *pb) {
    const BinString *a = (const BinString *)pa, *c = (const BinString *)pb;
    return (a->off > c->off) - (a->off < c->off);
}

/* Append one string. `run_bytes` is the on-file length (UTF-16LE: 2 per
   char); text always holds the decoded narrow form. False only on OOM. */
static bool push_string(BinString **arr, int *n, int *cap, const BinaryFile *b,
                        size_t start, size_t run_bytes, int enc) {
    BinString *s;
    size_t j, chars, step = (enc == BIN_STR_UTF16LE) ? 2 : 1;
    if (*n >= *cap) {
        int nc = *cap ? *cap * 2 : 256;
        BinString *na = (BinString *)realloc(*arr, (size_t)nc * sizeof(BinString));
        if (!na) return false;
        *arr = na; *cap = nc;
    }
    s = &(*arr)[*n];
    memset(s, 0, sizeof *s);
    s->off = start;
    s->len = run_bytes > (size_t)INT_MAX ? INT_MAX : (int)run_bytes;
    s->enc = enc;
    {
        uint64_t va = 0;
        s->va = binary_off_to_va(b, start, &va) ? va : (uint64_t)start;
    }
    chars = run_bytes / step;
    for (j = 0; j < chars && j < sizeof s->text - 1; j++)
        s->text[j] = (char)b->data[start + j * step];
    s->text[(chars < sizeof s->text) ? chars : sizeof s->text - 1] = '\0';
    (*n)++;
    return true;
}

bool analysis_strings(const BinaryFile *b, BinString **out, int *count) {
    BinString *arr = NULL;
    int n = 0, cap = 0;
    size_t i = 0;
    if (!out || !count) return false;
    *out = NULL; *count = 0;
    if (!b || !b->data) return false;
    /* pass 1: ASCII printable runs */
    while (i < b->len) {
        size_t start, run;
        if (!is_print_byte(b->data[i])) { i++; continue; }
        start = i;
        while (i < b->len && is_print_byte(b->data[i])) i++;
        run = i - start;
        if (run < 4) continue;
        if (!push_string(&arr, &n, &cap, b, start, run, BIN_STR_ASCII)) { free(arr); return false; }
        if (n >= 100000) break;
    }
    /* pass 2: UTF-16LE runs (printable byte + zero byte) at any alignment.
       Maximal pair runs only; the three-zero padding of wide-char arrays
       in structs breaks the run, so stray pairs stay below the minimum. */
    i = 0;
    while (i + 1 < b->len && n < 100000) {
        size_t j;
        if (!is_print_byte(b->data[i]) || b->data[i + 1] != 0) { i++; continue; }
        j = i;
        while (j + 1 < b->len && is_print_byte(b->data[j]) && b->data[j + 1] == 0) j += 2;
        if ((j - i) / 2 >= 4) {
            if (!push_string(&arr, &n, &cap, b, i, j - i, BIN_STR_UTF16LE)) { free(arr); return false; }
            i = j;
        } else {
            i++;
        }
    }
    if (n > 1) qsort(arr, (size_t)n, sizeof(BinString), cmp_string_off);
    *out = arr; *count = n;
    return true;
}
void analysis_free_strings(BinString *s) { free(s); }

void analysis_entropy(const BinaryFile *b, EntropyInfo *e) {
    int nb, i;
    double sum = 0.0, mx = 0.0;
    if (!e) return;
    memset(e, 0, sizeof *e);
    if (!b || !b->data || b->len == 0) return;
    nb = (int)((b->len + 255) / 256);
    e->blocks = (double *)malloc((size_t)nb * sizeof(double));
    if (!e->blocks) return;
    e->nblocks = nb;
    for (i = 0; i < nb; i++) {
        size_t off = (size_t)i * 256;
        size_t n = b->len - off;
        if (n > 256) n = 256;
        e->blocks[i] = shannon_entropy(b->data + off, n);
        sum += e->blocks[i];
        if (e->blocks[i] > mx) mx = e->blocks[i];
    }
    e->avg = sum / (double)nb;
    e->max = mx;
}
void analysis_free_entropy(EntropyInfo *e) {
    if (!e) return;
    free(e->blocks);
    memset(e, 0, sizeof *e);
}

/* ---- shared linear sweep ---- */
/* File range of a section clamped to the buffer, wrap-safe:
   hostile file_off+file_size must neither wrap nor read past len. */
static bool sec_range(const BinaryFile *b, const BinSection *s, size_t *off, size_t *end) {
    size_t avail;
    if (!s->file_size || s->file_off > (uint64_t)b->len) return false;
    *off = (size_t)s->file_off;
    avail = b->len - *off;
    *end = s->file_size > (uint64_t)avail ? b->len : *off + (size_t)s->file_size;
    return *end > *off;
}
typedef void (*InsnCb)(const BinaryFile *b, size_t off, uint64_t va, const Insn *ins, void *ctx);
static void sweep_exec(const BinaryFile *b, InsnCb cb, void *ctx, int max_insns) {
    int si, done = 0;
    if (!b || !b->data) return;
    for (si = 0; si < b->nsec; si++) {
        const BinSection *s = &b->secs[si];
        size_t end, off;
        uint64_t va;
        if (!(s->flags & BIN_SEC_EXEC)) continue;
        if (!sec_range(b, s, &off, &end)) continue;
        va = s->vaddr;
        while (off < end && done < max_insns) {
            Insn ins;
            int step = disasm_at(b, off, va, &ins);
            if (step < 1) step = 1;
            if (cb) cb(b, off, va, &ins, ctx);
            off += (size_t)step;
            va += (uint64_t)step;
            done++;
        }
        if (done >= max_insns) break;
    }
}

static int cmp_u64(const void *pa, const void *pb) {
    uint64_t a = *(const uint64_t *)pa, c = *(const uint64_t *)pb;
    return (a > c) - (a < c);
}
static int cmp_func(const void *pa, const void *pb) {
    const BinFunction *a = (const BinFunction *)pa, *c = (const BinFunction *)pb;
    return (a->addr > c->addr) - (a->addr < c->addr);
}
static int cmp_insnidx(const void *pa, const void *pb) {
    const InsnIdx *a = (const InsnIdx *)pa, *c = (const InsnIdx *)pb;
    return (a->off > c->off) - (a->off < c->off);
}

/* ---- xrefs ---- */
typedef struct { uint64_t *targets; int n, cap; } TargetList;
static void target_push(TargetList *tl, uint64_t t) {
    if (tl->n >= tl->cap) {
        int nc = tl->cap ? tl->cap * 2 : 512;
        uint64_t *na = (uint64_t *)realloc(tl->targets, (size_t)nc * sizeof(uint64_t));
        if (!na) return;
        tl->targets = na; tl->cap = nc;
    }
    tl->targets[tl->n++] = t;
}
/* Sort targets and tally duplicates into a malloc'd Xref array. */
static Xref *tally_targets(uint64_t *targets, int n, int *count) {
    Xref *out = NULL;
    int m = 0, i;
    if (count) *count = 0;
    if (n <= 0) return NULL;
    qsort(targets, (size_t)n, sizeof(uint64_t), cmp_u64);
    out = (Xref *)malloc((size_t)n * sizeof(Xref));
    if (!out) return NULL;
    for (i = 0; i < n; i++) {
        if (m > 0 && out[m - 1].target == targets[i]) out[m - 1].count++;
        else { out[m].target = targets[i]; out[m].count = 1; m++; }
    }
    if (count) *count = m;
    return out;
}
static void collect_target(const BinaryFile *b, size_t off, uint64_t va, const Insn *ins, void *ctx) {
    TargetList *tl = (TargetList *)ctx;
    (void)b; (void)off; (void)va;
    if (!ins->has_target || !ins->is_branch) return;
    target_push(tl, ins->target);
}
Xref *analysis_xrefs(const BinaryFile *b, int *count) {
    TargetList tl;
    Xref *out;
    if (count) *count = 0;
    memset(&tl, 0, sizeof tl);
    sweep_exec(b, collect_target, &tl, 2000000);
    out = tally_targets(tl.targets, tl.n, count);
    free(tl.targets);
    return out;
}
/* ARM64 ADRP + ADD/LDR page fusion tracker for exact data/string xrefs. */
typedef struct {
    uint64_t page[32];
    bool     valid[32];
    size_t   last_off;
    bool     have_last;
} AdrpFuse;

static bool a64_parse_u64(const char *s, uint64_t *out) {
    char *end = NULL;
    unsigned long long v;
    if (!s) return false;
    while (*s == ' ' || *s == '#') s++;
    if (!*s) return false;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) v = strtoull(s, &end, 16);
    else if (s[0] >= '0' && s[0] <= '9') v = strtoull(s, &end, 10);
    else return false;
    if (!end || end == s) return false;
    *out = (uint64_t)v;
    return true;
}

static int a64_reg_idx(const char *s) {
    int n = 0;
    if (!s || (s[0] != 'x' && s[0] != 'w') || s[1] < '0' || s[1] > '9') return -1;
    n = s[1] - '0';
    if (s[2] >= '0' && s[2] <= '9') {
        n = n * 10 + (s[2] - '0');
        if (s[3] >= '0' && s[3] <= '9') return -1;
    }
    return (n >= 0 && n <= 30) ? n : -1;
}

/* Returns true and writes *out_va when `ins` fuses with a prior ADRP in `af`. */
static bool adrp_fuse_step(AdrpFuse *af, const BinaryFile *b, size_t off,
                           const Insn *ins, uint64_t *out_va) {
    int rd;
    if (!af || !b || b->arch != ARCH_ARM64 || !ins) return false;
    /* Reset across section jumps or non-contiguous gaps. */
    if (!af->have_last || off < af->last_off || off - af->last_off > 16)
        memset(af->valid, 0, sizeof af->valid);
    af->last_off = off;
    af->have_last = true;

    if (!strcmp(ins->mnemonic, "ret") || !strcmp(ins->mnemonic, "b")) {
        memset(af->valid, 0, sizeof af->valid);
        return false;
    }
    if (!strcmp(ins->mnemonic, "adrp") && ins->has_target) {
        rd = a64_reg_idx(ins->operands);
        if (rd >= 0) {
            af->page[rd] = ins->target;
            af->valid[rd] = true;
        }
        return false;
    }
    if (!strcmp(ins->mnemonic, "add") && ins->operands[0] == 'x') {
        const char *c1 = strstr(ins->operands, ", x");
        const char *c2 = c1 ? strstr(c1 + 2, ", #") : NULL;
        if (c1 && c2) {
            int rs = a64_reg_idx(c1 + 2);
            uint64_t imm = 0;
            rd = a64_reg_idx(ins->operands);
            if (rs >= 0 && af->valid[rs] && a64_parse_u64(c2 + 2, &imm)) {
                uint64_t tgt = af->page[rs] + imm;
                if (rd >= 0 && rd != rs) af->valid[rd] = false;
                if (out_va) *out_va = tgt;
                return tgt != 0;
            }
        }
    }
    if ((!strcmp(ins->mnemonic, "ldr") || !strcmp(ins->mnemonic, "ldrb") ||
         !strcmp(ins->mnemonic, "ldrh") || !strcmp(ins->mnemonic, "ldrsw")) &&
        strchr(ins->operands, '[')) {
        const char *lb = strchr(ins->operands, '[');
        const char *rb = strchr(lb, ']');
        if (rb && lb[1] == 'x') {
            int rs = a64_reg_idx(lb + 1);
            const char *cm = strchr(lb, ',');
            uint64_t imm = 0;
            bool ok = true;
            if (cm && cm < rb) ok = a64_parse_u64(cm + 1, &imm);
            if (ok && rs >= 0 && af->valid[rs]) {
                uint64_t tgt = af->page[rs] + imm;
                rd = a64_reg_idx(ins->operands);
                if (rd >= 0) af->valid[rd] = false;
                if (out_va) *out_va = tgt;
                return tgt != 0;
            }
        }
    }
    /* Invalidate cached page if an unrelated instruction writes to that register. */
    if (!ins->is_branch) {
        rd = a64_reg_idx(ins->operands);
        if (rd >= 0 && strcmp(ins->mnemonic, "cmp") != 0 && strcmp(ins->mnemonic, "tst") != 0 &&
            strcmp(ins->mnemonic, "str") != 0 && strcmp(ins->mnemonic, "strb") != 0 &&
            strcmp(ins->mnemonic, "strh") != 0 && strcmp(ins->mnemonic, "cbz") != 0 &&
            strcmp(ins->mnemonic, "cbnz") != 0)
            af->valid[rd] = false;
    }
    return false;
}

typedef struct { TargetList tl; AdrpFuse af; } DataRefCtx;
static void collect_data_target(const BinaryFile *b, size_t off, uint64_t va, const Insn *ins, void *ctx) {
    DataRefCtx *dc = (DataRefCtx *)ctx;
    uint64_t fused = 0;
    (void)va;
    if (adrp_fuse_step(&dc->af, b, off, ins, &fused)) {
        target_push(&dc->tl, fused);
        return;
    }
    if (ins->has_ref) target_push(&dc->tl, ins->ref); /* structural data ref */
    else if (ins->has_target && !ins->is_branch) target_push(&dc->tl, ins->target); /* ARM64 adr/adrp/ldr-lit */
}
Xref *analysis_data_xrefs(const BinaryFile *b, int *count) {
    DataRefCtx dc;
    Xref *out;
    if (count) *count = 0;
    memset(&dc, 0, sizeof dc);
    sweep_exec(b, collect_data_target, &dc, 2000000);
    out = tally_targets(dc.tl.targets, dc.tl.n, count);
    free(dc.tl.targets);
    return out;
}
int analysis_xref_count_for(const Xref *xrefs, int n, uint64_t target) {
    int lo = 0, hi = n - 1;
    if (!xrefs) return 0;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (xrefs[mid].target == target) return xrefs[mid].count;
        if (xrefs[mid].target < target) lo = mid + 1;
        else hi = mid - 1;
    }
    return 0;
}
int analysis_xref_count_in(const Xref *xrefs, int n, uint64_t base, uint64_t span) {
    int lo = 0, hi = n - 1, first = n, total = 0, i;
    if (!xrefs || n <= 0 || span == 0) return 0;
    while (lo <= hi) { /* lower bound: first target >= base */
        int mid = lo + (hi - lo) / 2;
        if (xrefs[mid].target < base) lo = mid + 1;
        else { first = mid; hi = mid - 1; }
    }
    for (i = first; i < n; i++) {
        if (xrefs[i].target - base >= span) break; /* sorted: the rest are further */
        total += xrefs[i].count;
    }
    return total;
}

/* ---- directed xref edges ---- */
typedef struct { XrefEdge *e; int n, cap; AdrpFuse af; } EdgeList;
static void edge_push(EdgeList *el, uint64_t from_va, size_t from_off, uint64_t to_va, int kind) {
    if (el->n >= 500000) return; /* cap for adversarial binaries */
    if (el->n >= el->cap) {
        int nc = el->cap ? el->cap * 2 : 512;
        XrefEdge *ne = (XrefEdge *)realloc(el->e, (size_t)nc * sizeof(XrefEdge));
        if (!ne) return;
        el->e = ne; el->cap = nc;
    }
    el->e[el->n].from_va = from_va;
    el->e[el->n].from_off = from_off;
    el->e[el->n].to_va = to_va;
    el->e[el->n].kind = kind;
    el->n++;
}
static int cmp_edge_to(const void *pa, const void *pb) {
    const XrefEdge *a = (const XrefEdge *)pa, *c = (const XrefEdge *)pb;
    if (a->to_va != c->to_va) return (a->to_va > c->to_va) - (a->to_va < c->to_va);
    if (a->from_va != c->from_va) return (a->from_va > c->from_va) - (a->from_va < c->from_va);
    return (a->kind > c->kind) - (a->kind < c->kind);
}
static bool insn_is_cond_branch(const Insn *ins) {
    if (!ins || !ins->is_branch || ins->is_call) return false;
    return (ins->mnemonic[0] == 'j' && ins->mnemonic[1] != 'm' && ins->mnemonic[1] != '\0') ||
           (ins->mnemonic[0] == 'b' && ins->mnemonic[1] == '.') ||
           !strcmp(ins->mnemonic, "cbz") || !strcmp(ins->mnemonic, "cbnz") ||
           !strcmp(ins->mnemonic, "tbz") || !strcmp(ins->mnemonic, "tbnz") ||
           !strncmp(ins->mnemonic, "loop", 4) || !strcmp(ins->mnemonic, "jrcxz");
}
static void collect_edges(const BinaryFile *b, size_t off, uint64_t va, const Insn *ins, void *ctx) {
    EdgeList *el = (EdgeList *)ctx;
    uint64_t fused = 0;
    if (ins->has_target && ins->is_branch) {
        int kind = ins->is_call ? XREF_CALL : (insn_is_cond_branch(ins) ? XREF_JCC : XREF_JMP);
        edge_push(el, va, off, ins->target, kind);
    }
    if (adrp_fuse_step(&el->af, b, off, ins, &fused)) {
        edge_push(el, va, off, fused, XREF_DATA);
    } else if (ins->has_ref) {
        edge_push(el, va, off, ins->ref, XREF_DATA);
    } else if (ins->has_target && !ins->is_branch) {
        edge_push(el, va, off, ins->target, XREF_DATA);
    }
}
XrefEdge *analysis_xref_edges(const BinaryFile *b, int *count) {
    EdgeList el;
    if (count) *count = 0;
    memset(&el, 0, sizeof el);
    sweep_exec(b, collect_edges, &el, 2000000);
    if (el.n > 1) qsort(el.e, (size_t)el.n, sizeof(XrefEdge), cmp_edge_to);
    if (count) *count = el.n;
    return el.e;
}
int analysis_xrefs_to(const XrefEdge *edges, int n, uint64_t base, uint64_t span,
                      XrefEdge *out, int max_out) {
    int lo = 0, hi = n - 1, first = n, total = 0, i;
    if (!edges || n <= 0 || span == 0) return 0;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (edges[mid].to_va < base) lo = mid + 1;
        else { first = mid; hi = mid - 1; }
    }
    for (i = first; i < n; i++) {
        if (edges[i].to_va - base >= span) break;
        if (out && total < max_out) out[total] = edges[i];
        total++;
    }
    return total;
}
int analysis_xrefs_from(const XrefEdge *edges, int n, uint64_t func_va, uint64_t func_size,
                        XrefEdge *out, int max_out) {
    int i, total = 0;
    if (!edges || n <= 0 || func_size == 0) return 0;
    for (i = 0; i < n; i++) {
        if (edges[i].from_va >= func_va && edges[i].from_va - func_va < func_size) {
            if (out && total < max_out) out[total] = edges[i];
            total++;
        }
    }
    return total;
}

static const BinFunction *find_func_for_path(const BinFunction *funcs, int nfuncs, uint64_t va) {
    int lo = 0, hi = nfuncs - 1, ans = -1;
    if (!funcs || nfuncs <= 0) return NULL;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (funcs[mid].addr <= va) { ans = mid; lo = mid + 1; }
        else hi = mid - 1;
    }
    if (ans < 0) return NULL;
    if (va == funcs[ans].addr) return &funcs[ans];
    if (funcs[ans].size && va - funcs[ans].addr < funcs[ans].size) return &funcs[ans];
    return NULL;
}

int analysis_find_call_path(const XrefEdge *edges, int nedges,
                            const BinFunction *funcs, int nfuncs,
                            uint64_t start_va, uint64_t target_va,
                            int max_depth, uint64_t *out_path, int max_hops) {
    enum { BFS_CAP = 512 };
    uint64_t qva[BFS_CAP];
    int qpar[BFS_CAP];
    int qdep[BFS_CAP];
    int qh = 0, qt = 0, found = -1;
    const BinFunction *sf, *tf;
    uint64_t start_fn, target_fn;
    if (!edges || nedges <= 0 || !funcs || nfuncs <= 0 || !out_path || max_hops <= 0) return 0;
    if (max_depth < 1) max_depth = 1;
    if (max_depth > 12) max_depth = 12;

    sf = find_func_for_path(funcs, nfuncs, start_va);
    tf = find_func_for_path(funcs, nfuncs, target_va);
    start_fn = sf ? sf->addr : start_va;
    target_fn = tf ? tf->addr : target_va;
    if (!start_fn || !target_fn) return 0;
    if (start_fn == target_fn) {
        out_path[0] = start_fn;
        return 1;
    }

    qva[qt] = start_fn; qpar[qt] = -1; qdep[qt] = 0; qt++;
    while (qh < qt) {
        uint64_t cur = qva[qh];
        int d = qdep[qh];
        const BinFunction *cf;
        uint64_t csize;
        int i;
        if (d < max_depth) {
            cf = find_func_for_path(funcs, nfuncs, cur);
            csize = (cf && cf->size) ? cf->size : 0x400;
            for (i = 0; i < nedges; i++) {
                const XrefEdge *e = &edges[i];
                uint64_t nxt;
                const BinFunction *nf;
                int k;
                bool seen = false;
                if (e->kind != XREF_CALL && e->kind != XREF_JMP) continue;
                if (e->from_va < cur || e->from_va - cur >= csize) continue;
                /* Ignore intra-function jumps (not tail calls). */
                if (e->kind == XREF_JMP && e->to_va >= cur && e->to_va - cur < csize) continue;
                nf = find_func_for_path(funcs, nfuncs, e->to_va);
                nxt = nf ? nf->addr : e->to_va;
                if (nxt == target_fn || e->to_va == target_va) {
                    if (qt < BFS_CAP) {
                        qva[qt] = nxt; qpar[qt] = qh; qdep[qt] = d + 1;
                        found = qt++;
                        break;
                    }
                }
                for (k = 0; k < qt; k++) {
                    if (qva[k] == nxt) { seen = true; break; }
                }
                if (!seen && qt < BFS_CAP) {
                    qva[qt] = nxt; qpar[qt] = qh; qdep[qt] = d + 1; qt++;
                }
            }
            if (found >= 0) break;
        }
        qh++;
    }
    if (found < 0) return 0;
    {
        uint64_t rev[64];
        int nr = 0, cur = found, i, out_n;
        while (cur >= 0 && nr < 64) {
            rev[nr++] = qva[cur];
            cur = qpar[cur];
        }
        out_n = nr < max_hops ? nr : max_hops;
        for (i = 0; i < out_n; i++)
            out_path[i] = rev[nr - 1 - i];
        return out_n;
    }
}

void analysis_format_call_path(const BinFunction *funcs, int nfuncs,
                               const uint64_t *path, int npath,
                               char *out, size_t cap) {
    size_t pos = 0;
    int i;
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!path || npath <= 0) return;
    for (i = 0; i < npath && pos + 1 < cap; i++) {
        const BinFunction *fn = find_func_for_path(funcs, nfuncs, path[i]);
        int w;
        if (fn && fn->addr == path[i] && fn->name[0])
            w = snprintf(out + pos, cap - pos, "%s%s", i ? " -> " : "", fn->name);
        else
            w = snprintf(out + pos, cap - pos, "%ssub_%llx", i ? " -> " : "", (unsigned long long)path[i]);
        if (w < 0) break;
        pos += (size_t)w < cap - pos ? (size_t)w : cap - pos - 1;
    }
}

/* ---- functions ---- */
/* Candidate addresses carry their discovery origin (BinFunction.source
   values) so duplicates resolve to the strongest evidence:
   symbol > entry > linker starts (PE .pdata / Mach-O function-starts)
   > call target > prologue scan. */
typedef struct { uint64_t addr; int src; } AddrEnt;
typedef struct { AddrEnt *v; int n, cap; } AddrList;
static int src_rank(int src) {
    switch (src) {
    case 0: return 0; /* symbol */
    case 2: return 1; /* entry */
    case 4: return 2; /* PE .pdata */
    case 5: return 2; /* Mach-O function starts */
    case 1: return 3; /* call target */
    default: return 4; /* prologue scan */
    }
}
static void addr_push_src(AddrList *al, uint64_t a, int src) {
    if (a == 0) return;
    if (al->n >= 65536) return; /* cap: adversarial call/prologue storms */
    if (al->n >= al->cap) {
        int nc = al->cap ? al->cap * 2 : 256;
        AddrEnt *na = (AddrEnt *)realloc(al->v, (size_t)nc * sizeof(AddrEnt));
        if (!na) return;
        al->v = na; al->cap = nc;
    }
    al->v[al->n].addr = a;
    al->v[al->n].src = src;
    al->n++;
}
static void addr_push(AddrList *al, uint64_t a) { addr_push_src(al, a, 1); }
static int cmp_addent(const void *pa, const void *pb) {
    const AddrEnt *a = (const AddrEnt *)pa, *c = (const AddrEnt *)pb;
    if (a->addr != c->addr) return (a->addr > c->addr) - (a->addr < c->addr);
    return src_rank(a->src) - src_rank(c->src);
}
typedef struct { const BinaryFile *b; AddrList *calls; } FuncCtx;
static void collect_calls(const BinaryFile *b, size_t off, uint64_t va, const Insn *ins, void *ctx) {
    FuncCtx *fc = (FuncCtx *)ctx;
    (void)b; (void)off; (void)va;
    if (ins->is_call && ins->has_target) addr_push(fc->calls, ins->target);
}
/* ARM64 frame prologue: stp x29, x30, [sp, #-imm]! — pre-indexed pair
   store of fp/lr that decrements sp. Fixed encodings bits (64-bit store,
   pre-index mode, Rt2=x30, Rn=sp, Rt=x29) mask-match one template;
   imm7 at bits 21-15 must be negative or sp never moved. */
static bool arm64_prologue_stp(uint32_t w) {
    int imm7;
    if ((w & 0xFFC07FFFu) != 0xA9807BFDu) return false;
    imm7 = (int)((w >> 15) & 0x7Fu);
    if (imm7 >= 64) imm7 -= 128;
    return imm7 < 0;
}
static uint32_t rd32_at(const BinaryFile *b, size_t off) {
    const uint8_t *d = b->data + off;
    uint32_t w = (uint32_t)d[0] | ((uint32_t)d[1] << 8) | ((uint32_t)d[2] << 16) | ((uint32_t)d[3] << 24);
    if (!b->little_endian) /* file words are big-endian: unswap */
        w = (w >> 24) | ((w >> 8) & 0xFF00u) | ((w << 8) & 0xFF0000u) | (w << 24);
    return w;
}
static void scan_prologues(const BinaryFile *b, AddrList *out) {
    int si;
    if (!b || !b->data) return;
    if (b->arch == ARCH_ARM) return; /* 32-bit ARM: no pattern yet */
    for (si = 0; si < b->nsec; si++) {
        const BinSection *s = &b->secs[si];
        size_t end, start, i;
        if (!(s->flags & BIN_SEC_EXEC)) continue;
        if (!sec_range(b, s, &start, &end)) continue;
        if (b->arch == ARCH_ARM64) {
            size_t skip = (size_t)((4u - ((uint32_t)s->vaddr & 3u)) & 3u); /* VA-aligned words only */
            for (i = start + skip; i + 3 < end; i += 4) {
                uint32_t w = rd32_at(b, i);
                if (arm64_prologue_stp(w)) {
                    addr_push_src(out, s->vaddr + (uint64_t)(i - s->file_off), 3);
                } else if ((w == 0xD503237Fu || w == 0xD503233Fu || w == 0xD503245Fu) &&
                           i + 7 < end && arm64_prologue_stp(rd32_at(b, i + 4))) {
                    /* pacibsp / paciasp / bti c followed by frame prologue */
                    addr_push_src(out, s->vaddr + (uint64_t)(i - s->file_off), 3);
                }
            }
            continue;
        }
        for (i = start; i + 3 < end; i++) {
            if (b->data[i] == 0xF3 && b->data[i + 1] == 0x0F && b->data[i + 2] == 0x1E &&
                b->data[i + 3] == 0xFA && i + 7 < end &&
                b->data[i + 4] == 0x55 && b->data[i + 5] == 0x48 &&
                b->data[i + 6] == 0x89 && b->data[i + 7] == 0xE5) {
                /* endbr64 ; push rbp ; mov rbp, rsp */
                addr_push_src(out, s->vaddr + (uint64_t)(i - s->file_off), 3);
                i += 7;
            } else if (b->data[i] == 0x55 && b->data[i + 1] == 0x48 && b->data[i + 2] == 0x89 && b->data[i + 3] == 0xE5) {
                addr_push_src(out, s->vaddr + (uint64_t)(i - s->file_off), 3);
            }
        }
    }
}
int analysis_functions(const BinaryFile *b, BinFunction **out) {
    AddrList all;
    FuncCtx fc;
    BinFunction *arr = NULL;
    int n = 0, i, j, pi = 0, npairs = 0;
    uint64_t *ranges = NULL;
    int nranges = 0, ranges_owned = 0;
    if (!out) return -1;
    *out = NULL;
    if (!b || !b->data) return 0;
    npairs = b->pdata ? b->npdata / 2 : 0;
    memset(&all, 0, sizeof all);
    fc.b = b; fc.calls = &all;
    /* symbols first (they carry names + sizes) */
    for (i = 0; i < b->nsym; i++) {
        const BinSymbol *sym = &b->syms[i];
        if (!sym->defined || !sym->addr) continue;
        if (sym->type != 2) continue; /* FUNC only; objects listed via symbols elsewhere */
        if (!binary_section_at_va(b, sym->addr)) continue;
        addr_push_src(&all, sym->addr, 0);
    }
    /* PE .pdata begins: linker-authoritative function starts */
    for (i = 0; i + 1 < b->npdata; i += 2) {
        if (b->pdata[i] && binary_section_at_va(b, b->pdata[i]))
            addr_push_src(&all, b->pdata[i], 4);
    }
    /* Mach-O LC_FUNCTION_STARTS: linker-recorded function starts */
    for (i = 0; i < b->nfstarts; i++) {
        if (b->fstarts[i] && binary_section_at_va(b, b->fstarts[i]))
            addr_push_src(&all, b->fstarts[i], 5);
    }
    if (b->entry) addr_push_src(&all, b->entry, 2);
    sweep_exec(b, collect_calls, &fc, 2000000);
    scan_prologues(b, &all);
    if (all.n == 0) { free(all.v); return 0; }
    qsort(all.v, (size_t)all.n, sizeof(AddrEnt), cmp_addent);
    arr = (BinFunction *)malloc((size_t)all.n * sizeof(BinFunction));
    if (!arr) { free(all.v); return -1; }
    /* unified [begin,end) ranges for interior filtering: PE .pdata pairs
       directly, or Mach-O function starts paired with their successor
       (the last start pairs with its section end) */
    if (npairs) { ranges = b->pdata; nranges = npairs; }
    else if (b->nfstarts > 0) {
        const BinSection *ls = binary_section_at_va(b, b->fstarts[b->nfstarts - 1]);
        uint64_t last_end = ls ? ls->vaddr + ls->file_size : UINT64_MAX;
        int k;
        ranges = (uint64_t *)malloc((size_t)b->nfstarts * 2 * sizeof(uint64_t));
        if (ranges) {
            ranges_owned = 1;
            for (k = 0; k < b->nfstarts; k++) {
                ranges[k * 2 + 0] = b->fstarts[k];
                ranges[k * 2 + 1] = (k + 1 < b->nfstarts) ? b->fstarts[k + 1] : last_end;
            }
            nranges = b->nfstarts;
        }
    }
    for (i = 0; i < all.n; i++) {
        uint64_t a = all.v[i].addr;
        const BinSymbol *sym;
        size_t off;
        if (n > 0 && arr[n - 1].addr == a) continue; /* dedup exact */
        /* call/scan candidates strictly inside a linker range (.pdata or
           Mach-O function starts) are bogus (mid-function bytes), never
           real starts. Well-formed files sort ranges by begin, so a
           merge pointer suffices; unsorted hostile ranges merely
           degrade to unfiltered candidates. */
        while (pi < nranges && ranges[pi * 2 + 1] <= a) pi++;
        if (pi < nranges && (all.v[i].src == 1 || all.v[i].src == 3) &&
            ranges[pi * 2] < a && a < ranges[pi * 2 + 1]) continue;
        if (!binary_va_to_off(b, a, &off)) continue; /* target outside image: skip */
        memset(&arr[n], 0, sizeof arr[n]);
        arr[n].addr = a;
        arr[n].off = off;
        arr[n].source = all.v[i].src;
        sym = binary_symbol_at(b, a);
        if (sym && sym->defined && sym->addr == a && sym->name[0]) {
            snprintf(arr[n].name, sizeof arr[n].name, "%s", sym->name);
            arr[n].source = 0;
            if (sym->size) arr[n].size = sym->size;
        }
        if (b->entry && a == b->entry && arr[n].source == 1) arr[n].source = 2;
        if (!arr[n].name[0]) snprintf(arr[n].name, sizeof arr[n].name, "sub_%llx", (unsigned long long)a);
        n++;
    }
    free(all.v);
    if (ranges_owned) free(ranges);
    /* exact extents from PE .pdata ranges beginning at each function */
    if (npairs) {
        pi = 0;
        for (j = 0; j < n; j++) {
            while (pi < npairs && b->pdata[pi * 2] < arr[j].addr) pi++;
            if (pi < npairs && b->pdata[pi * 2] == arr[j].addr &&
                b->pdata[pi * 2 + 1] > arr[j].addr)
                arr[j].size = b->pdata[pi * 2 + 1] - arr[j].addr;
        }
    }
    /* sizes from neighbours where symbols did not provide one */
    for (j = 0; j < n; j++) {
        if (arr[j].size == 0) {
            const BinSection *s = binary_section_at_va(b, arr[j].addr);
            uint64_t limit = s ? (s->vaddr + s->file_size) : (arr[j].addr + 0x1000);
            uint64_t next = limit;
            if (j + 1 < n) {
                const BinSection *ns = binary_section_at_va(b, arr[j + 1].addr);
                if (ns == s || !s) next = arr[j + 1].addr;
            }
            if (next > arr[j].addr && next - arr[j].addr <= 0x100000)
                arr[j].size = next - arr[j].addr;
        }
    }
    qsort(arr, (size_t)n, sizeof(BinFunction), cmp_func);
    *out = arr;
    return n;
}

/* ---- instruction index ---- */
typedef struct { InsnIdx *idx; int n, cap; } IdxCtx;
static void idx_push(const BinaryFile *b, size_t off, uint64_t va, const Insn *ins, void *ctx) {
    IdxCtx *ic = (IdxCtx *)ctx;
    (void)b; (void)ins;
    if (ic->n >= ic->cap) return;
    ic->idx[ic->n].off = off;
    ic->idx[ic->n].va = va;
    ic->n++;
}
InsnIdx *analysis_insn_index(const BinaryFile *b, int *count) {
    IdxCtx ic;
    if (count) *count = 0;
    ic.n = 0; ic.cap = 262144;
    ic.idx = (InsnIdx *)malloc((size_t)ic.cap * sizeof(InsnIdx));
    if (!ic.idx) return NULL;
    sweep_exec(b, idx_push, &ic, ic.cap);
    qsort(ic.idx, (size_t)ic.n, sizeof(InsnIdx), cmp_insnidx);
    if (count) *count = ic.n;
    return ic.idx;
}
int analysis_insn_find(const InsnIdx *idx, int n, size_t off) {
    int lo = 0, hi = n - 1, ans = -1;
    if (!idx || n <= 0) return -1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (idx[mid].off <= off) { ans = mid; lo = mid + 1; }
        else hi = mid - 1;
    }
    return ans;
}

/* ---- search (KMP: linear even for pathological pattern/text pairs;
   the previous naive scan cost O(n*m) on e.g. "aaaa...b" in "aaaa...") ---- */
static size_t find_naive_from(const BinaryFile *b, const uint8_t *pat, size_t plen, size_t from) {
    size_t i;
    if (from > b->len || plen > b->len - from) return SIZE_MAX;
    for (i = from; i + plen <= b->len; i++) {
        if (b->data[i] == pat[0] && !memcmp(b->data + i, pat, plen)) return i;
    }
    return SIZE_MAX;
}
static size_t *kmp_table(const uint8_t *pat, size_t plen) {
    size_t *pi, i, k;
    if (plen > SIZE_MAX / sizeof(size_t)) return NULL;
    pi = (size_t *)malloc(plen * sizeof(size_t));
    if (!pi) return NULL;
    pi[0] = 0;
    k = 0;
    for (i = 1; i < plen; i++) {
        while (k > 0 && pat[i] != pat[k]) k = pi[k - 1];
        if (pat[i] == pat[k]) k++;
        pi[i] = k;
    }
    return pi;
}
static size_t kmp_first(const BinaryFile *b, const uint8_t *pat, size_t plen,
                        const size_t *pi, size_t from) {
    size_t i = from, j = 0;
    if (from > b->len) return SIZE_MAX;
    while (i < b->len) {
        if (b->data[i] == pat[j]) {
            i++; j++;
            if (j == plen) return i - plen;
        } else if (j > 0) {
            j = pi[j - 1];
        } else {
            i++;
        }
    }
    return SIZE_MAX;
}
size_t analysis_find_bytes(const BinaryFile *b, const uint8_t *pat, size_t plen,
                           size_t from, bool wrap) {
    size_t *pi, r;
    if (!b || !b->data || !pat || plen == 0 || plen > b->len) return SIZE_MAX;
    pi = kmp_table(pat, plen);
    if (!pi) {
        r = find_naive_from(b, pat, plen, from);
        if (r == SIZE_MAX && wrap) r = find_naive_from(b, pat, plen, 0);
        return r;
    }
    r = kmp_first(b, pat, plen, pi, from);
    if (r == SIZE_MAX && wrap) r = kmp_first(b, pat, plen, pi, 0);
    free(pi);
    return r;
}
size_t analysis_find_bytes_before(const BinaryFile *b, const uint8_t *pat, size_t plen,
                                  size_t before) {
    size_t *pi, i = 0, j = 0, best = SIZE_MAX;
    if (!b || !b->data || !pat || plen == 0 || plen > b->len) return SIZE_MAX;
    pi = kmp_table(pat, plen);
    if (!pi) { /* OOM fallback: forward naive walk keeping the last hit */
        size_t at = 0;
        while ((at = find_naive_from(b, pat, plen, at)) != SIZE_MAX) {
            if (at >= before) break;
            best = at;
            if (at >= b->len - plen) break;
            at++;
        }
        return best;
    }
    while (i < b->len) {
        size_t start;
        if (b->data[i] == pat[j]) {
            i++; j++;
            if (j == plen) {
                start = i - plen;
                if (start >= before) break; /* starts only grow from here */
                best = start;
                j = pi[j - 1];
            }
        } else if (j > 0) {
            j = pi[j - 1];
        } else {
            i++;
        }
    }
    free(pi);
    return best;
}
size_t analysis_find_text(const BinaryFile *b, const char *needle, size_t from, bool wrap) {
    if (!needle || !needle[0]) return SIZE_MAX;
    return analysis_find_bytes(b, (const uint8_t *)needle, strlen(needle), from, wrap);
}

static int mhex_digit(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
int analysis_parse_masked_hex(const char *s, uint8_t *pat, uint8_t *mask, int cap) {
    int n = 0;
    if (!s || !pat || !mask || cap <= 0) return 0;
    while (*s) {
        while (*s == ' ' || *s == '\t' || *s == ',' || *s == ';' || *s == '-') s++;
        if (!*s) break;
        if (n >= cap) return 0;
        if (s[0] == '?') {
            if (s[1] == '?') {
                pat[n] = 0; mask[n] = 0x00; n++; s += 2;
            } else {
                int lo = mhex_digit((unsigned char)s[1]);
                if (lo < 0) { pat[n] = 0; mask[n] = 0x00; n++; s += 1; }
                else { pat[n] = (uint8_t)lo; mask[n] = 0x0F; n++; s += 2; }
            }
        } else {
            int hi = mhex_digit((unsigned char)s[0]);
            if (hi < 0) return 0;
            if (s[1] == '?') {
                pat[n] = (uint8_t)(hi << 4); mask[n] = 0xF0; n++; s += 2;
            } else {
                int lo = mhex_digit((unsigned char)s[1]);
                if (lo < 0) return 0;
                pat[n] = (uint8_t)((hi << 4) | lo);
                mask[n] = 0xFF;
                n++;
                s += 2;
            }
        }
    }
    return n;
}
static bool match_masked_at(const uint8_t *data, const uint8_t *pat, const uint8_t *mask, size_t plen) {
    size_t j;
    for (j = 0; j < plen; j++)
        if ((data[j] & mask[j]) != (pat[j] & mask[j])) return false;
    return true;
}
size_t analysis_find_masked(const BinaryFile *b, const uint8_t *pat, const uint8_t *mask,
                            size_t plen, size_t from, bool wrap) {
    size_t i;
    bool exact = true;
    if (!b || !b->data || !pat || !mask || plen == 0 || plen > b->len) return SIZE_MAX;
    for (i = 0; i < plen; i++) if (mask[i] != 0xFF) { exact = false; break; }
    if (exact) return analysis_find_bytes(b, pat, plen, from, wrap);
    if (from <= b->len - plen) {
        for (i = from; i + plen <= b->len; i++)
            if (match_masked_at(b->data + i, pat, mask, plen)) return i;
    }
    if (wrap) {
        size_t lim = from < b->len - plen + 1 ? from : b->len - plen + 1;
        for (i = 0; i < lim; i++)
            if (match_masked_at(b->data + i, pat, mask, plen)) return i;
    }
    return SIZE_MAX;
}
size_t analysis_find_masked_before(const BinaryFile *b, const uint8_t *pat, const uint8_t *mask,
                                   size_t plen, size_t before) {
    size_t i, lim;
    bool exact = true;
    if (!b || !b->data || !pat || !mask || plen == 0 || plen > b->len || before == 0) return SIZE_MAX;
    for (i = 0; i < plen; i++) if (mask[i] != 0xFF) { exact = false; break; }
    if (exact) return analysis_find_bytes_before(b, pat, plen, before);
    lim = before;
    if (lim > b->len - plen + 1) lim = b->len - plen + 1;
    for (i = lim; i > 0; i--) {
        if (match_masked_at(b->data + (i - 1), pat, mask, plen)) return i - 1;
    }
    return SIZE_MAX;
}

/* ---- control-flow graph ---- */
static int block_index_of(const CfgBlock *blks, int n, uint64_t va) {
    int lo = 0, hi = n - 1, ans = -1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (blks[mid].va <= va) { ans = mid; lo = mid + 1; }
        else hi = mid - 1;
    }
    if (ans < 0) return -1;
    if (va < blks[ans].va + blks[ans].bytes) return ans;
    return -1;
}
int cfg_block_at(const CfgBlock *blocks, int n, uint64_t va) {
    if (!blocks || n <= 0) return -1;
    return block_index_of(blocks, n, va);
}

int cfg_build(const BinaryFile *b, uint64_t func_va, uint64_t func_size, CfgBlock **out) {
    size_t start_off = 0, end_off = 0, off;
    uint64_t va, end_va;
    uint64_t *leaders = NULL;
    int nlead = 0, lead_cap = 0, guard = 0;
    CfgBlock *blks = NULL;
    int nblk = 0, blk_cap = 0, i, j;
    if (!out) return -1;
    *out = NULL;
    if (!b || !b->data || func_size == 0) return -1;
    if (!binary_va_to_off(b, func_va, &start_off)) return -1;
    end_va = func_va + func_size;
    if (end_va < func_va) end_va = UINT64_MAX; /* wrapped size: saturate */
    /* end offset: translate end VA, else clamp to section/file end */
    if (!binary_va_to_off(b, end_va - 1, &end_off)) {
        const BinSection *s = binary_section_at_va(b, func_va);
        size_t soff = 0, send = 0;
        end_off = (s && sec_range(b, s, &soff, &send)) ? send : b->len;
    } else {
        end_off++;
    }
    if (end_off > b->len) end_off = b->len;
    if (end_off <= start_off) return -1;

#define PUSH_LEADER(v) do { \
        if (nlead >= lead_cap) { \
            int nc_ = lead_cap ? lead_cap * 2 : 64; \
            uint64_t *nl_ = (uint64_t *)realloc(leaders, (size_t)nc_ * sizeof(uint64_t)); \
            if (!nl_) { free(leaders); return -1; } \
            leaders = nl_; lead_cap = nc_; \
        } \
        leaders[nlead++] = (v); \
    } while (0)
    PUSH_LEADER(func_va);
    /* pass 1: linear sweep collecting leaders */
    off = start_off; va = func_va;
    while (off < end_off && guard++ < 1000000) {
        Insn ins;
        int step = disasm_at(b, off, va, &ins);
        size_t noff;
        uint64_t nva;
        if (step < 1) step = 1;
        noff = off + (size_t)step;
        nva = va + (uint64_t)step;
        if (ins.has_target && ins.is_branch && ins.target >= func_va && ins.target < end_va)
            PUSH_LEADER(ins.target);
        /* any jmp/jcc/ret (non-call branch) starts a fresh block after it */
        if (ins.is_branch && !ins.is_call && nva < end_va)
            PUSH_LEADER(nva);
        (void)noff;
        off = noff; va = nva;
    }
    if (nlead > 1) qsort(leaders, (size_t)nlead, sizeof(uint64_t), cmp_u64);
    /* dedup */
    {
        int w = 0;
        for (i = 0; i < nlead; i++) {
            if (w == 0 || leaders[i] != leaders[w - 1]) leaders[w++] = leaders[i];
        }
        nlead = w;
    }
    /* pass 2: cut blocks at leaders, record terminators */
    for (i = 0; i < nlead; i++) {
        uint64_t bva = leaders[i];
        size_t boff = 0;
        uint64_t bend = (i + 1 < nlead) ? leaders[i + 1] : end_va;
        CfgBlock *blk;
        int is_last_term = TERM_FALL;
        if (!binary_va_to_off(b, bva, &boff)) continue;
        if (boff < start_off || boff >= end_off) continue;
        if (nblk >= blk_cap) {
            int nc = blk_cap ? blk_cap * 2 : 32;
            CfgBlock *nb = (CfgBlock *)realloc(blks, (size_t)nc * sizeof(CfgBlock));
            if (!nb) { free(leaders); free(blks); return -1; }
            blks = nb; blk_cap = nc;
        }
        blk = &blks[nblk];
        memset(blk, 0, sizeof *blk);
        blk->off = boff; blk->va = bva;
        blk->succ1 = blk->succ2 = -1;
        blk->edge1_kind = EDGE_BRANCH; blk->edge2_kind = EDGE_FALL;
        {
            size_t coff = boff;
            uint64_t cva = bva;
            guard = 0;
            while (coff < end_off && cva < bend && guard++ < 100000) {
                Insn ins;
                int step = disasm_at(b, coff, cva, &ins);
                if (step < 1) step = 1;
                blk->ninsn++;
                blk->bytes = (coff + (size_t)step) - boff;
                coff += (size_t)step;
                cva += (uint64_t)step;
                if (ins.is_call) {
                    /* calls stay inside the block; remember first call edge for display */
                    if (blk->succ1 < 0 && ins.has_target) { /* resolved later */ }
                    is_last_term = TERM_FALL;
                    continue;
                }
                if (!strcmp(ins.mnemonic, "ret") || !strcmp(ins.mnemonic, "ud2")) {
                    is_last_term = TERM_RET;
                    break;
                }
                if (ins.is_branch) {
                    /* conditional? x86 jcc (j* except jmp), ARM b.cond/cbz/tbz, loop* */
                    bool cond = (ins.mnemonic[0] == 'j' && ins.mnemonic[1] != 'm' && ins.mnemonic[1] != '\0') ||
                                (ins.mnemonic[0] == 'b' && ins.mnemonic[1] == '.') ||
                                !strcmp(ins.mnemonic, "cbz") || !strcmp(ins.mnemonic, "cbnz") ||
                                !strcmp(ins.mnemonic, "tbz") || !strcmp(ins.mnemonic, "tbnz") ||
                                !strncmp(ins.mnemonic, "loop", 4) || !strcmp(ins.mnemonic, "jrcxz");
                    is_last_term = cond ? TERM_JCC : TERM_JMP;
                    break;
                }
            }
        }
        blk->term = is_last_term;
        nblk++;
    }
    free(leaders);
    if (nblk == 0) { free(blks); return 0; }
    /* pass 3: resolve successors by re-decoding each block's terminator */
    for (i = 0; i < nblk; i++) {
        CfgBlock *blk = &blks[i];
        size_t coff = blk->off;
        uint64_t cva = blk->va;
        uint64_t call_va = 0;
        for (j = 0; j < blk->ninsn; j++) {
            Insn ins;
            int step = disasm_at(b, coff, cva, &ins);
            if (step < 1) step = 1;
            if (ins.is_call && ins.has_target && blk->succ1 < 0) call_va = ins.target;
            if (j == blk->ninsn - 1) {
                if (blk->term == TERM_RET) {
                    blk->succ1 = blk->succ2 = -1;
                } else if (ins.is_branch && blk->term == TERM_JCC) {
                    blk->succ1 = ins.has_target ? block_index_of(blks, nblk, ins.target) : -1;
                    blk->succ2 = (i + 1 < nblk) ? i + 1 : -1;
                    blk->edge1_kind = EDGE_BRANCH;
                } else if (ins.is_branch && blk->term == TERM_JMP) {
                    blk->succ1 = ins.has_target ? block_index_of(blks, nblk, ins.target) : -1;
                    blk->edge1_kind = EDGE_BRANCH;
                } else {
                    blk->succ1 = (i + 1 < nblk) ? i + 1 : -1;
                    blk->edge1_kind = EDGE_FALL;
                }
                if (blk->succ1 < 0 && call_va) {
                    blk->succ1 = block_index_of(blks, nblk, call_va);
                    blk->edge1_kind = EDGE_CALL;
                }
            }
            coff += (size_t)step;
            cva += (uint64_t)step;
        }
    }
    *out = blks;
    return nblk;
#undef PUSH_LEADER
}
