/* scalpel_chronicle.c - Chronicle: Scalpel's proprietary content-addressed
   spacetime VCS for reverse engineering & multi-agent collaboration.
   Pure first-party C99: FIPS 180-4 SHA-256, causal DAG, Lamport clocks,
   LCA, 3-way semantic diff/merge, and portable Chronicle Bundles. */
#include "scalpel_chronicle.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ---------------- first-party SHA-256 (FIPS 180-4) ---------------- */
typedef struct {
    uint32_t h[8];
    uint64_t total;
    uint8_t  buf[64];
    size_t   buflen;
} Sha256Ctx;

static const uint32_t SHA256_K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static uint32_t ror32(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }

static void sha256_block(Sha256Ctx *c, const uint8_t b[64]) {
    uint32_t w[64], a, b0, c0, d, e, f, g, h;
    int i;
    for (i = 0; i < 16; i++) {
        w[i] = ((uint32_t)b[i * 4] << 24) | ((uint32_t)b[i * 4 + 1] << 16) |
               ((uint32_t)b[i * 4 + 2] << 8) | (uint32_t)b[i * 4 + 3];
    }
    for (i = 16; i < 64; i++) {
        uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = c->h[0]; b0 = c->h[1]; c0 = c->h[2]; d = c->h[3];
    e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
    for (i = 0; i < 64; i++) {
        uint32_t S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        uint32_t maj = (a & b0) ^ (a & c0) ^ (b0 & c0);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c0; c0 = b0; b0 = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b0; c->h[2] += c0; c->h[3] += d;
    c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

static void sha256_init(Sha256Ctx *c) {
    c->h[0] = 0x6a09e667u; c->h[1] = 0xbb67ae85u; c->h[2] = 0x3c6ef372u; c->h[3] = 0xa54ff53au;
    c->h[4] = 0x510e527fu; c->h[5] = 0x9b05688cu; c->h[6] = 0x1f83d9abu; c->h[7] = 0x5be0cd19u;
    c->total = 0; c->buflen = 0;
}

static void sha256_update(Sha256Ctx *c, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    if (!p || len == 0) return;
    c->total += (uint64_t)len;
    if (c->buflen > 0) {
        size_t take = 64 - c->buflen;
        if (take > len) take = len;
        memcpy(c->buf + c->buflen, p, take);
        c->buflen += take; p += take; len -= take;
        if (c->buflen == 64) { sha256_block(c, c->buf); c->buflen = 0; }
    }
    while (len >= 64) { sha256_block(c, p); p += 64; len -= 64; }
    if (len > 0) { memcpy(c->buf, p, len); c->buflen = len; }
}

static void sha256_final_hex(Sha256Ctx *c, char out[65]) {
    uint64_t bits = c->total * 8u;
    uint8_t pad[64];
    int i;
    memset(pad, 0, sizeof pad);
    pad[0] = 0x80u;
    sha256_update(c, pad, (c->buflen < 56) ? (56 - c->buflen) : (120 - c->buflen));
    for (i = 0; i < 8; i++) pad[i] = (uint8_t)(bits >> (56 - i * 8));
    sha256_update(c, pad, 8);
    for (i = 0; i < 8; i++)
        snprintf(out + i * 8, 9, "%08x", c->h[i]);
    out[64] = '\0';
}

void chron_sha256_hex(const void *data, size_t len, char out[65]) {
    Sha256Ctx c;
    sha256_init(&c);
    sha256_update(&c, data, len);
    sha256_final_hex(&c, out);
}

/* ---------------- snapshot helpers ---------------- */
void chron_snapshot_init(ChronSnapshot *s) {
    if (s) memset(s, 0, sizeof *s);
}

void chron_snapshot_free(ChronSnapshot *s) {
    if (!s) return;
    free(s->patches);
    free(s->renames);
    free(s->comments);
    free(s->protos);
    free(s->marks);
    free(s->findings);
    free(s->tasks);
    memset(s, 0, sizeof *s);
}

static void *dup_arr(const void *src, int n, size_t elem) {
    void *p;
    if (!src || n <= 0) return NULL;
    p = malloc((size_t)n * elem);
    if (p) memcpy(p, src, (size_t)n * elem);
    return p;
}

bool chron_snapshot_clone(const ChronSnapshot *src, ChronSnapshot *dst) {
    if (!src || !dst) return false;
    memset(dst, 0, sizeof *dst);
    if (src->npatches > 0) {
        dst->patches = (ChronPatch *)dup_arr(src->patches, src->npatches, sizeof(ChronPatch));
        if (!dst->patches) goto fail;
        dst->npatches = src->npatches;
    }
    if (src->nrenames > 0) {
        dst->renames = (ChronRename *)dup_arr(src->renames, src->nrenames, sizeof(ChronRename));
        if (!dst->renames) goto fail;
        dst->nrenames = src->nrenames;
    }
    if (src->ncomments > 0) {
        dst->comments = (ChronComment *)dup_arr(src->comments, src->ncomments, sizeof(ChronComment));
        if (!dst->comments) goto fail;
        dst->ncomments = src->ncomments;
    }
    if (src->nprotos > 0) {
        dst->protos = (ChronProto *)dup_arr(src->protos, src->nprotos, sizeof(ChronProto));
        if (!dst->protos) goto fail;
        dst->nprotos = src->nprotos;
    }
    if (src->nmarks > 0) {
        dst->marks = (ChronMark *)dup_arr(src->marks, src->nmarks, sizeof(ChronMark));
        if (!dst->marks) goto fail;
        dst->nmarks = src->nmarks;
    }
    if (src->nfindings > 0) {
        dst->findings = (ChronFinding *)dup_arr(src->findings, src->nfindings, sizeof(ChronFinding));
        if (!dst->findings) goto fail;
        dst->nfindings = src->nfindings;
    }
    if (src->ntasks > 0) {
        dst->tasks = (ChronTaskSnap *)dup_arr(src->tasks, src->ntasks, sizeof(ChronTaskSnap));
        if (!dst->tasks) goto fail;
        dst->ntasks = src->ntasks;
    }
    return true;
fail:
    chron_snapshot_free(dst);
    return false;
}

static int cmp_patch(const void *a, const void *b) {
    size_t x = ((const ChronPatch *)a)->off, y = ((const ChronPatch *)b)->off;
    return (x > y) - (x < y);
}
static int cmp_rename(const void *a, const void *b) {
    uint64_t x = ((const ChronRename *)a)->va, y = ((const ChronRename *)b)->va;
    return (x > y) - (x < y);
}
static int cmp_comment(const void *a, const void *b) {
    uint64_t x = ((const ChronComment *)a)->va, y = ((const ChronComment *)b)->va;
    return (x > y) - (x < y);
}
static int cmp_proto(const void *a, const void *b) {
    uint64_t x = ((const ChronProto *)a)->va, y = ((const ChronProto *)b)->va;
    return (x > y) - (x < y);
}
static int cmp_mark(const void *a, const void *b) {
    size_t x = ((const ChronMark *)a)->off, y = ((const ChronMark *)b)->off;
    return (x > y) - (x < y);
}
static int cmp_finding(const void *a, const void *b) {
    int x = ((const ChronFinding *)a)->id, y = ((const ChronFinding *)b)->id;
    return (x > y) - (x < y);
}
static int cmp_task(const void *a, const void *b) {
    int x = ((const ChronTaskSnap *)a)->id, y = ((const ChronTaskSnap *)b)->id;
    return (x > y) - (x < y);
}

void chron_snapshot_canonicalize(ChronSnapshot *s) {
    if (!s) return;
    if (s->npatches > 1) qsort(s->patches, (size_t)s->npatches, sizeof(ChronPatch), cmp_patch);
    if (s->nrenames > 1) qsort(s->renames, (size_t)s->nrenames, sizeof(ChronRename), cmp_rename);
    if (s->ncomments > 1) qsort(s->comments, (size_t)s->ncomments, sizeof(ChronComment), cmp_comment);
    if (s->nprotos > 1) qsort(s->protos, (size_t)s->nprotos, sizeof(ChronProto), cmp_proto);
    if (s->nmarks > 1) qsort(s->marks, (size_t)s->nmarks, sizeof(ChronMark), cmp_mark);
    if (s->nfindings > 1) qsort(s->findings, (size_t)s->nfindings, sizeof(ChronFinding), cmp_finding);
    if (s->ntasks > 1) qsort(s->tasks, (size_t)s->ntasks, sizeof(ChronTaskSnap), cmp_task);
}

static void emit_snapshot_json(const ChronSnapshot *s, JsonBuf *jb) {
    int i;
    jb_obj_open(jb);
    jb_key(jb, "patches");
    jb_arr_open(jb);
    for (i = 0; i < s->npatches; i++) {
        jb_obj_open(jb);
        jb_kv_u64(jb, "off", (uint64_t)s->patches[i].off);
        jb_kv_u64(jb, "orig", s->patches[i].orig);
        jb_kv_u64(jb, "val", s->patches[i].val);
        jb_obj_close(jb);
    }
    jb_arr_close(jb);

    jb_key(jb, "renames");
    jb_arr_open(jb);
    for (i = 0; i < s->nrenames; i++) {
        jb_obj_open(jb);
        jb_kv_hex64(jb, "va", s->renames[i].va);
        jb_kv_str(jb, "name", s->renames[i].name);
        jb_kv_str(jb, "author", s->renames[i].author);
        jb_obj_close(jb);
    }
    jb_arr_close(jb);

    jb_key(jb, "comments");
    jb_arr_open(jb);
    for (i = 0; i < s->ncomments; i++) {
        jb_obj_open(jb);
        jb_kv_hex64(jb, "va", s->comments[i].va);
        jb_kv_str(jb, "text", s->comments[i].text);
        jb_kv_str(jb, "author", s->comments[i].author);
        jb_obj_close(jb);
    }
    jb_arr_close(jb);

    jb_key(jb, "protos");
    jb_arr_open(jb);
    for (i = 0; i < s->nprotos; i++) {
        jb_obj_open(jb);
        jb_kv_hex64(jb, "va", s->protos[i].va);
        jb_kv_str(jb, "sig", s->protos[i].sig);
        jb_kv_str(jb, "author", s->protos[i].author);
        jb_obj_close(jb);
    }
    jb_arr_close(jb);

    jb_key(jb, "marks");
    jb_arr_open(jb);
    for (i = 0; i < s->nmarks; i++) {
        jb_obj_open(jb);
        jb_kv_u64(jb, "off", (uint64_t)s->marks[i].off);
        jb_kv_str(jb, "note", s->marks[i].note);
        jb_obj_close(jb);
    }
    jb_arr_close(jb);

    jb_key(jb, "findings");
    jb_arr_open(jb);
    for (i = 0; i < s->nfindings; i++) {
        const ChronFinding *f = &s->findings[i];
        jb_obj_open(jb);
        jb_kv_i64(jb, "id", f->id);
        jb_kv_hex64(jb, "va", f->va);
        jb_kv_u64(jb, "len", f->len);
        jb_kv_str(jb, "category", f->category);
        jb_kv_i64(jb, "severity", f->severity);
        jb_kv_i64(jb, "confidence", f->confidence);
        jb_kv_i64(jb, "status", f->status);
        jb_kv_str(jb, "title", f->title);
        jb_kv_str(jb, "detail", f->detail);
        jb_kv_str(jb, "author", f->author);
        jb_kv_str(jb, "reviewed_by", f->reviewed_by);
        jb_kv_str(jb, "review_note", f->review_note);
        jb_obj_close(jb);
    }
    jb_arr_close(jb);

    jb_key(jb, "tasks");
    jb_arr_open(jb);
    for (i = 0; i < s->ntasks; i++) {
        const ChronTaskSnap *t = &s->tasks[i];
        jb_obj_open(jb);
        jb_kv_i64(jb, "id", t->id);
        jb_kv_hex64(jb, "target_va", t->target_va);
        jb_kv_i64(jb, "priority", t->priority);
        jb_kv_i64(jb, "status", t->status);
        jb_kv_str(jb, "title", t->title);
        jb_kv_str(jb, "assignee", t->assignee);
        jb_kv_str(jb, "result", t->result);
        jb_obj_close(jb);
    }
    jb_arr_close(jb);
    jb_obj_close(jb);
}

static bool parse_snapshot_json(const JsonVal *obj, ChronSnapshot *s) {
    const JsonVal *arr;
    int i;
    chron_snapshot_init(s);
    if (!obj || obj->type != JSON_OBJ) return false;

    arr = json_obj_get(obj, "patches");
    if (arr && arr->type == JSON_ARR && arr->u.arr.count > 0) {
        s->patches = (ChronPatch *)calloc((size_t)arr->u.arr.count, sizeof(ChronPatch));
        if (!s->patches) goto oom;
        for (i = 0; i < arr->u.arr.count; i++) {
            const JsonVal *it = arr->u.arr.items[i];
            if (!it || it->type != JSON_OBJ) continue;
            s->patches[s->npatches].off = (size_t)json_get_u64(it, "off", 0);
            s->patches[s->npatches].orig = (uint8_t)json_get_u64(it, "orig", 0);
            s->patches[s->npatches].val = (uint8_t)json_get_u64(it, "val", 0);
            s->npatches++;
        }
    }
    arr = json_obj_get(obj, "renames");
    if (arr && arr->type == JSON_ARR && arr->u.arr.count > 0) {
        s->renames = (ChronRename *)calloc((size_t)arr->u.arr.count, sizeof(ChronRename));
        if (!s->renames) goto oom;
        for (i = 0; i < arr->u.arr.count; i++) {
            const JsonVal *it = arr->u.arr.items[i];
            uint64_t va = 0;
            if (!it || it->type != JSON_OBJ || !json_get_addr(it, "va", &va)) continue;
            s->renames[s->nrenames].va = va;
            snprintf(s->renames[s->nrenames].name, sizeof s->renames[0].name, "%s", json_get_str(it, "name", ""));
            snprintf(s->renames[s->nrenames].author, sizeof s->renames[0].author, "%s", json_get_str(it, "author", ""));
            s->nrenames++;
        }
    }
    arr = json_obj_get(obj, "comments");
    if (arr && arr->type == JSON_ARR && arr->u.arr.count > 0) {
        s->comments = (ChronComment *)calloc((size_t)arr->u.arr.count, sizeof(ChronComment));
        if (!s->comments) goto oom;
        for (i = 0; i < arr->u.arr.count; i++) {
            const JsonVal *it = arr->u.arr.items[i];
            uint64_t va = 0;
            if (!it || it->type != JSON_OBJ || !json_get_addr(it, "va", &va)) continue;
            s->comments[s->ncomments].va = va;
            snprintf(s->comments[s->ncomments].text, sizeof s->comments[0].text, "%s", json_get_str(it, "text", ""));
            snprintf(s->comments[s->ncomments].author, sizeof s->comments[0].author, "%s", json_get_str(it, "author", ""));
            s->ncomments++;
        }
    }
    arr = json_obj_get(obj, "protos");
    if (arr && arr->type == JSON_ARR && arr->u.arr.count > 0) {
        s->protos = (ChronProto *)calloc((size_t)arr->u.arr.count, sizeof(ChronProto));
        if (!s->protos) goto oom;
        for (i = 0; i < arr->u.arr.count; i++) {
            const JsonVal *it = arr->u.arr.items[i];
            uint64_t va = 0;
            if (!it || it->type != JSON_OBJ || !json_get_addr(it, "va", &va)) continue;
            s->protos[s->nprotos].va = va;
            snprintf(s->protos[s->nprotos].sig, sizeof s->protos[0].sig, "%s", json_get_str(it, "sig", ""));
            snprintf(s->protos[s->nprotos].author, sizeof s->protos[0].author, "%s", json_get_str(it, "author", ""));
            s->nprotos++;
        }
    }
    arr = json_obj_get(obj, "marks");
    if (arr && arr->type == JSON_ARR && arr->u.arr.count > 0) {
        s->marks = (ChronMark *)calloc((size_t)arr->u.arr.count, sizeof(ChronMark));
        if (!s->marks) goto oom;
        for (i = 0; i < arr->u.arr.count; i++) {
            const JsonVal *it = arr->u.arr.items[i];
            if (!it || it->type != JSON_OBJ) continue;
            s->marks[s->nmarks].off = (size_t)json_get_u64(it, "off", 0);
            snprintf(s->marks[s->nmarks].note, sizeof s->marks[0].note, "%s", json_get_str(it, "note", ""));
            s->nmarks++;
        }
    }
    arr = json_obj_get(obj, "findings");
    if (arr && arr->type == JSON_ARR && arr->u.arr.count > 0) {
        s->findings = (ChronFinding *)calloc((size_t)arr->u.arr.count, sizeof(ChronFinding));
        if (!s->findings) goto oom;
        for (i = 0; i < arr->u.arr.count; i++) {
            const JsonVal *it = arr->u.arr.items[i];
            ChronFinding *f;
            if (!it || it->type != JSON_OBJ) continue;
            f = &s->findings[s->nfindings++];
            f->id = (int)json_get_i64(it, "id", 0);
            json_get_addr(it, "va", &f->va);
            f->len = json_get_u64(it, "len", 0);
            snprintf(f->category, sizeof f->category, "%s", json_get_str(it, "category", "note"));
            f->severity = (int)json_get_i64(it, "severity", 0);
            f->confidence = (int)json_get_i64(it, "confidence", 50);
            f->status = (int)json_get_i64(it, "status", 0);
            snprintf(f->title, sizeof f->title, "%s", json_get_str(it, "title", ""));
            snprintf(f->detail, sizeof f->detail, "%s", json_get_str(it, "detail", ""));
            snprintf(f->author, sizeof f->author, "%s", json_get_str(it, "author", ""));
            snprintf(f->reviewed_by, sizeof f->reviewed_by, "%s", json_get_str(it, "reviewed_by", ""));
            snprintf(f->review_note, sizeof f->review_note, "%s", json_get_str(it, "review_note", ""));
        }
    }
    arr = json_obj_get(obj, "tasks");
    if (arr && arr->type == JSON_ARR && arr->u.arr.count > 0) {
        s->tasks = (ChronTaskSnap *)calloc((size_t)arr->u.arr.count, sizeof(ChronTaskSnap));
        if (!s->tasks) goto oom;
        for (i = 0; i < arr->u.arr.count; i++) {
            const JsonVal *it = arr->u.arr.items[i];
            ChronTaskSnap *t;
            if (!it || it->type != JSON_OBJ) continue;
            t = &s->tasks[s->ntasks++];
            t->id = (int)json_get_i64(it, "id", 0);
            json_get_addr(it, "target_va", &t->target_va);
            t->priority = (int)json_get_i64(it, "priority", 1);
            t->status = (int)json_get_i64(it, "status", 0);
            snprintf(t->title, sizeof t->title, "%s", json_get_str(it, "title", ""));
            snprintf(t->assignee, sizeof t->assignee, "%s", json_get_str(it, "assignee", ""));
            snprintf(t->result, sizeof t->result, "%s", json_get_str(it, "result", ""));
        }
    }
    chron_snapshot_canonicalize(s);
    return true;
oom:
    chron_snapshot_free(s);
    return false;
}

void chron_snapshot_hash(const ChronSnapshot *s, char out[65]) {
    JsonBuf jb;
    jb_init(&jb);
    emit_snapshot_json(s, &jb);
    chron_sha256_hex(jb_str_data(&jb), jb.len, out);
    jb_free(&jb);
}

/* ---------------- repo lifecycle ---------------- */
void chron_repo_init(ChronRepo *r, const uint8_t *bin_data, size_t bin_len, const char *bin_name) {
    char seed[256], h[65];
    if (!r) return;
    memset(r, 0, sizeof *r);
    if (bin_data && bin_len > 0) chron_sha256_hex(bin_data, bin_len, r->binary_sha256);
    if (bin_name && bin_name[0]) snprintf(r->binary_name, sizeof r->binary_name, "%s", bin_name);
    snprintf(seed, sizeof seed, "chronicle:%s:%s:%lld", r->binary_sha256, r->binary_name, (long long)time(NULL));
    chron_sha256_hex(seed, strlen(seed), h);
    memcpy(r->repo_id, h, 32);
    r->repo_id[32] = '\0';
    snprintf(r->head_branch, sizeof r->head_branch, "main");
}

void chron_repo_free(ChronRepo *r) {
    int i;
    if (!r) return;
    for (i = 0; i < r->ncommits; i++) chron_snapshot_free(&r->commits[i].snap);
    free(r->commits);
    free(r->branches);
    free(r->tags);
    memset(r, 0, sizeof *r);
}

int chron_find_branch(const ChronRepo *r, const char *name) {
    int i;
    if (!r || !name || !name[0]) return -1;
    for (i = 0; i < r->nbranches; i++)
        if (!strcmp(r->branches[i].name, name)) return i;
    return -1;
}

int chron_find_tag(const ChronRepo *r, const char *name) {
    int i;
    if (!r || !name || !name[0]) return -1;
    for (i = 0; i < r->ntags; i++)
        if (!strcmp(r->tags[i].name, name)) return i;
    return -1;
}

static int find_commit_exact(const ChronRepo *r, const char *id) {
    int i;
    if (!r || !id || !id[0]) return -1;
    for (i = 0; i < r->ncommits; i++)
        if (!strcmp(r->commits[i].id, id)) return i;
    return -1;
}

int chron_resolve_ref(const ChronRepo *r, const char *ref) {
    int bi, ti, i, hit = -1, hits = 0;
    size_t len;
    if (!r) return -1;
    if (!ref || !ref[0] || !strcmp(ref, "HEAD"))
        return find_commit_exact(r, r->head_commit);
    if (!strncmp(ref, "chr:", 4)) ref += 4;
    bi = chron_find_branch(r, ref);
    if (bi >= 0) return find_commit_exact(r, r->branches[bi].tip);
    ti = chron_find_tag(r, ref);
    if (ti >= 0) return find_commit_exact(r, r->tags[ti].commit_id);
    i = find_commit_exact(r, ref);
    if (i >= 0) return i;
    len = strlen(ref);
    if (len < 4) return -1;
    for (i = 0; i < r->ncommits; i++) {
        if (!strncmp(r->commits[i].id, ref, len)) { hit = i; hits++; }
    }
    return hits == 1 ? hit : -1;
}

static bool ensure_branch_slot(ChronRepo *r, const char *name, const char *tip,
                               const char *owner, const char *desc) {
    int bi = chron_find_branch(r, name);
    if (bi >= 0) {
        snprintf(r->branches[bi].tip, sizeof r->branches[bi].tip, "%s", tip ? tip : "");
        return true;
    }
    if (r->nbranches >= r->branch_cap) {
        int nc = r->branch_cap ? r->branch_cap * 2 : 8;
        ChronBranch *nb = (ChronBranch *)realloc(r->branches, (size_t)nc * sizeof(ChronBranch));
        if (!nb) return false;
        r->branches = nb; r->branch_cap = nc;
    }
    memset(&r->branches[r->nbranches], 0, sizeof(ChronBranch));
    snprintf(r->branches[r->nbranches].name, sizeof r->branches[0].name, "%s", name);
    snprintf(r->branches[r->nbranches].tip, sizeof r->branches[0].tip, "%s", tip ? tip : "");
    snprintf(r->branches[r->nbranches].owner, sizeof r->branches[0].owner, "%s", owner ? owner : "human");
    snprintf(r->branches[r->nbranches].desc, sizeof r->branches[0].desc, "%s", desc ? desc : "");
    r->branches[r->nbranches].created_at = (int64_t)time(NULL);
    r->nbranches++;
    return true;
}

static int append_commit_raw(ChronRepo *r, const ChronCommit *c) {
    int ex = find_commit_exact(r, c->id);
    if (ex >= 0) return ex;
    if (r->ncommits >= r->commit_cap) {
        int nc = r->commit_cap ? r->commit_cap * 2 : 16;
        ChronCommit *nc2 = (ChronCommit *)realloc(r->commits, (size_t)nc * sizeof(ChronCommit));
        if (!nc2) return -1;
        r->commits = nc2; r->commit_cap = nc;
    }
    r->commits[r->ncommits] = *c;
    if (!chron_snapshot_clone(&c->snap, &r->commits[r->ncommits].snap)) return -1;
    return r->ncommits++;
}

static bool make_commit_internal(ChronRepo *r, const ChronSnapshot *snap,
                                 const char *parent1, const char *parent2,
                                 const char *author, const char *role,
                                 const char *message, uint64_t focus_va,
                                 char out_id[65]) {
    ChronCommit c;
    JsonBuf hdr;
    int idx;
    if (!r || !snap) return false;
    memset(&c, 0, sizeof c);
    if (!chron_snapshot_clone(snap, &c.snap)) return false;
    chron_snapshot_canonicalize(&c.snap);
    chron_snapshot_hash(&c.snap, c.tree_hash);

    r->lamport++;
    c.lamport = r->lamport;
    c.timestamp = (int64_t)time(NULL);
    c.focus_va = focus_va;
    if (parent1 && parent1[0]) snprintf(c.parent1, sizeof c.parent1, "%s", parent1);
    if (parent2 && parent2[0]) snprintf(c.parent2, sizeof c.parent2, "%s", parent2);
    snprintf(c.branch, sizeof c.branch, "%s", r->head_branch[0] ? r->head_branch : "detached");
    snprintf(c.author, sizeof c.author, "%s", (author && author[0]) ? author : "human");
    snprintf(c.role, sizeof c.role, "%s", (role && role[0]) ? role : "analyst");
    snprintf(c.message, sizeof c.message, "%s", (message && message[0]) ? message : "checkpoint");

    jb_init(&hdr);
    jb_obj_open(&hdr);
    jb_kv_str(&hdr, "binary", r->binary_sha256);
    jb_kv_str(&hdr, "parent1", c.parent1);
    jb_kv_str(&hdr, "parent2", c.parent2);
    jb_kv_str(&hdr, "tree", c.tree_hash);
    jb_kv_str(&hdr, "branch", c.branch);
    jb_kv_str(&hdr, "author", c.author);
    jb_kv_str(&hdr, "role", c.role);
    jb_kv_str(&hdr, "message", c.message);
    jb_kv_u64(&hdr, "lamport", c.lamport);
    jb_kv_i64(&hdr, "ts", c.timestamp);
    jb_obj_close(&hdr);
    chron_sha256_hex(jb_str_data(&hdr), hdr.len, c.id);
    jb_free(&hdr);

    idx = append_commit_raw(r, &c);
    chron_snapshot_free(&c.snap);
    if (idx < 0) return false;

    snprintf(r->head_commit, sizeof r->head_commit, "%s", r->commits[idx].id);
    if (r->head_branch[0])
        ensure_branch_slot(r, r->head_branch, r->head_commit, c.author, "");
    if (out_id) snprintf(out_id, 65, "%s", r->head_commit);
    return true;
}

bool chron_commit(ChronRepo *r, const ChronSnapshot *snap,
                  const char *author, const char *role, const char *message,
                  uint64_t focus_va, char out_id[65]) {
    if (!r) return false;
    return make_commit_internal(r, snap, r->head_commit, "", author, role, message, focus_va, out_id);
}

static bool valid_ref_name(const char *s) {
    size_t i;
    if (!s || !s[0] || strlen(s) >= 60) return false;
    if (!strcmp(s, "HEAD")) return false;
    for (i = 0; s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '-' || c == '_' || c == '/' || c == '.')) return false;
    }
    return true;
}

bool chron_create_branch(ChronRepo *r, const char *name, const char *from_ref,
                         const char *owner, const char *desc, char *err, size_t err_cap) {
    int base_idx;
    if (!r || !valid_ref_name(name)) {
        if (err && err_cap) snprintf(err, err_cap, "invalid branch name");
        return false;
    }
    if (chron_find_branch(r, name) >= 0) {
        if (err && err_cap) snprintf(err, err_cap, "branch '%s' already exists", name);
        return false;
    }
    base_idx = chron_resolve_ref(r, (from_ref && from_ref[0]) ? from_ref : "HEAD");
    if (base_idx < 0 && r->ncommits > 0) {
        if (err && err_cap) snprintf(err, err_cap, "base ref not found");
        return false;
    }
    return ensure_branch_slot(r, name, base_idx >= 0 ? r->commits[base_idx].id : "", owner, desc);
}

bool chron_delete_branch(ChronRepo *r, const char *name, char *err, size_t err_cap) {
    int bi;
    if (!r || !name) return false;
    if (!strcmp(r->head_branch, name)) {
        if (err && err_cap) snprintf(err, err_cap, "cannot delete active branch '%s'", name);
        return false;
    }
    bi = chron_find_branch(r, name);
    if (bi < 0) {
        if (err && err_cap) snprintf(err, err_cap, "branch '%s' not found", name);
        return false;
    }
    memmove(&r->branches[bi], &r->branches[bi + 1], (size_t)(r->nbranches - bi - 1) * sizeof(ChronBranch));
    r->nbranches--;
    return true;
}

bool chron_create_tag(ChronRepo *r, const char *name, const char *target_ref,
                      const char *author, const char *note, char *err, size_t err_cap) {
    int ci;
    if (!r || !valid_ref_name(name)) {
        if (err && err_cap) snprintf(err, err_cap, "invalid tag name");
        return false;
    }
    if (chron_find_tag(r, name) >= 0) {
        if (err && err_cap) snprintf(err, err_cap, "tag '%s' already exists", name);
        return false;
    }
    ci = chron_resolve_ref(r, (target_ref && target_ref[0]) ? target_ref : "HEAD");
    if (ci < 0) {
        if (err && err_cap) snprintf(err, err_cap, "target commit not found");
        return false;
    }
    if (r->ntags >= r->tag_cap) {
        int nc = r->tag_cap ? r->tag_cap * 2 : 8;
        ChronTag *nt = (ChronTag *)realloc(r->tags, (size_t)nc * sizeof(ChronTag));
        if (!nt) return false;
        r->tags = nt; r->tag_cap = nc;
    }
    memset(&r->tags[r->ntags], 0, sizeof(ChronTag));
    snprintf(r->tags[r->ntags].name, sizeof r->tags[0].name, "%s", name);
    snprintf(r->tags[r->ntags].commit_id, sizeof r->tags[0].commit_id, "%s", r->commits[ci].id);
    snprintf(r->tags[r->ntags].author, sizeof r->tags[0].author, "%s", (author && author[0]) ? author : "human");
    snprintf(r->tags[r->ntags].note, sizeof r->tags[0].note, "%s", note ? note : "");
    r->tags[r->ntags].created_at = (int64_t)time(NULL);
    r->ntags++;
    return true;
}

bool chron_checkout(ChronRepo *r, const char *ref, ChronSnapshot *out_snap,
                    char *err, size_t err_cap) {
    int bi, ci;
    if (!r || !ref || !ref[0]) {
        if (err && err_cap) snprintf(err, err_cap, "missing ref");
        return false;
    }
    bi = chron_find_branch(r, ref);
    if (bi >= 0) {
        ci = find_commit_exact(r, r->branches[bi].tip);
        snprintf(r->head_branch, sizeof r->head_branch, "%s", r->branches[bi].name);
        snprintf(r->head_commit, sizeof r->head_commit, "%s", r->branches[bi].tip);
        if (out_snap) {
            if (ci >= 0) return chron_snapshot_clone(&r->commits[ci].snap, out_snap);
            chron_snapshot_init(out_snap);
        }
        return true;
    }
    ci = chron_resolve_ref(r, ref);
    if (ci < 0) {
        if (err && err_cap) snprintf(err, err_cap, "unknown Chronicle ref '%s'", ref);
        return false;
    }
    r->head_branch[0] = '\0'; /* detached HEAD time-travel */
    snprintf(r->head_commit, sizeof r->head_commit, "%s", r->commits[ci].id);
    if (out_snap) return chron_snapshot_clone(&r->commits[ci].snap, out_snap);
    return true;
}

/* ---------------- DAG traversal & LCA ---------------- */
static void collect_ancestors(const ChronRepo *r, int start, int *dist) {
    int *q;
    int qh = 0, qt = 0, i;
    for (i = 0; i < r->ncommits; i++) dist[i] = -1;
    if (start < 0 || start >= r->ncommits) return;
    q = (int *)malloc((size_t)r->ncommits * sizeof(int));
    if (!q) return;
    dist[start] = 0;
    q[qt++] = start;
    while (qh < qt) {
        int cur = q[qh++];
        int p1 = find_commit_exact(r, r->commits[cur].parent1);
        int p2 = find_commit_exact(r, r->commits[cur].parent2);
        if (p1 >= 0 && dist[p1] < 0) { dist[p1] = dist[cur] + 1; q[qt++] = p1; }
        if (p2 >= 0 && dist[p2] < 0) { dist[p2] = dist[cur] + 1; q[qt++] = p2; }
    }
    free(q);
}

bool chron_is_ancestor(const ChronRepo *r, int anc_idx, int desc_idx) {
    int *dist;
    bool ok;
    if (!r || anc_idx < 0 || desc_idx < 0 || anc_idx >= r->ncommits || desc_idx >= r->ncommits)
        return false;
    if (anc_idx == desc_idx) return true;
    dist = (int *)malloc((size_t)r->ncommits * sizeof(int));
    if (!dist) return false;
    collect_ancestors(r, desc_idx, dist);
    ok = (dist[anc_idx] >= 0);
    free(dist);
    return ok;
}

int chron_lca(const ChronRepo *r, int idx_a, int idx_b) {
    int *da, *db, i, best = -1, best_sum = 0x7FFFFFFF;
    if (!r || idx_a < 0 || idx_b < 0 || r->ncommits <= 0) return -1;
    da = (int *)malloc((size_t)r->ncommits * sizeof(int));
    db = (int *)malloc((size_t)r->ncommits * sizeof(int));
    if (!da || !db) { free(da); free(db); return -1; }
    collect_ancestors(r, idx_a, da);
    collect_ancestors(r, idx_b, db);
    for (i = 0; i < r->ncommits; i++) {
        if (da[i] >= 0 && db[i] >= 0) {
            int sum = da[i] + db[i];
            if (sum < best_sum) { best_sum = sum; best = i; }
        }
    }
    free(da); free(db);
    return best;
}

typedef struct { int idx; uint64_t lamport; int64_t ts; } LogItem;
static int cmp_log_desc(const void *pa, const void *pb) {
    const LogItem *a = (const LogItem *)pa, *b = (const LogItem *)pb;
    if (a->lamport != b->lamport) return (b->lamport > a->lamport) - (b->lamport < a->lamport);
    return (b->ts > a->ts) - (b->ts < a->ts);
}

int chron_log(const ChronRepo *r, const char *from_ref, int *out_idx, int max_out) {
    int start, *dist, i, n = 0;
    LogItem *items;
    if (!r || r->ncommits <= 0 || !out_idx || max_out <= 0) return 0;
    start = chron_resolve_ref(r, (from_ref && from_ref[0]) ? from_ref : "HEAD");
    if (start < 0) return 0;
    dist = (int *)malloc((size_t)r->ncommits * sizeof(int));
    items = (LogItem *)malloc((size_t)r->ncommits * sizeof(LogItem));
    if (!dist || !items) { free(dist); free(items); return 0; }
    collect_ancestors(r, start, dist);
    for (i = 0; i < r->ncommits; i++) {
        if (dist[i] >= 0) {
            items[n].idx = i;
            items[n].lamport = r->commits[i].lamport;
            items[n].ts = r->commits[i].timestamp;
            n++;
        }
    }
    if (n > 1) qsort(items, (size_t)n, sizeof(LogItem), cmp_log_desc);
    if (n > max_out) n = max_out;
    for (i = 0; i < n; i++) out_idx[i] = items[i].idx;
    free(dist); free(items);
    return n;
}

/* ---------------- lookup helpers on snapshots ---------------- */
static const ChronPatch *find_patch(const ChronSnapshot *s, size_t off) {
    int i;
    if (!s) return NULL;
    for (i = 0; i < s->npatches; i++) if (s->patches[i].off == off) return &s->patches[i];
    return NULL;
}
static const ChronRename *find_rename(const ChronSnapshot *s, uint64_t va) {
    int i;
    if (!s) return NULL;
    for (i = 0; i < s->nrenames; i++) if (s->renames[i].va == va) return &s->renames[i];
    return NULL;
}
static const ChronComment *find_comment(const ChronSnapshot *s, uint64_t va) {
    int i;
    if (!s) return NULL;
    for (i = 0; i < s->ncomments; i++) if (s->comments[i].va == va) return &s->comments[i];
    return NULL;
}
static const ChronProto *find_proto(const ChronSnapshot *s, uint64_t va) {
    int i;
    if (!s) return NULL;
    for (i = 0; i < s->nprotos; i++) if (s->protos[i].va == va) return &s->protos[i];
    return NULL;
}
static const ChronMark *find_mark(const ChronSnapshot *s, size_t off) {
    int i;
    if (!s) return NULL;
    for (i = 0; i < s->nmarks; i++) if (s->marks[i].off == off) return &s->marks[i];
    return NULL;
}
static const ChronFinding *find_finding(const ChronSnapshot *s, int id) {
    int i;
    if (!s) return NULL;
    for (i = 0; i < s->nfindings; i++) if (s->findings[i].id == id) return &s->findings[i];
    return NULL;
}
static const ChronTaskSnap *find_task(const ChronSnapshot *s, int id) {
    int i;
    if (!s) return NULL;
    for (i = 0; i < s->ntasks; i++) if (s->tasks[i].id == id) return &s->tasks[i];
    return NULL;
}

static bool finding_eq(const ChronFinding *a, const ChronFinding *b) {
    return a->va == b->va && a->len == b->len && a->severity == b->severity &&
           a->confidence == b->confidence && a->status == b->status &&
           !strcmp(a->category, b->category) && !strcmp(a->title, b->title) &&
           !strcmp(a->detail, b->detail) && !strcmp(a->reviewed_by, b->reviewed_by) &&
           !strcmp(a->review_note, b->review_note);
}

/* ---------------- semantic diff ---------------- */
void chron_diff_snapshots(const ChronSnapshot *a, const ChronSnapshot *b,
                          ChronDiffSummary *out, JsonBuf *jb) {
    ChronDiffSummary d;
    int i;
    memset(&d, 0, sizeof d);
    if (jb) jb_obj_open(jb);

    /* Patches */
    if (jb) { jb_key(jb, "patches"); jb_arr_open(jb); }
    for (i = 0; b && i < b->npatches; i++) {
        const ChronPatch *pa = find_patch(a, b->patches[i].off);
        if (!pa) {
            d.patches_added++;
            if (jb) { jb_obj_open(jb); jb_kv_str(jb, "op", "add"); jb_kv_u64(jb, "off", b->patches[i].off); jb_kv_u64(jb, "val", b->patches[i].val); jb_obj_close(jb); }
        } else if (pa->val != b->patches[i].val) {
            d.patches_modified++;
            if (jb) { jb_obj_open(jb); jb_kv_str(jb, "op", "mod"); jb_kv_u64(jb, "off", b->patches[i].off); jb_kv_u64(jb, "from", pa->val); jb_kv_u64(jb, "to", b->patches[i].val); jb_obj_close(jb); }
        }
    }
    for (i = 0; a && i < a->npatches; i++) {
        if (!find_patch(b, a->patches[i].off)) {
            d.patches_removed++;
            if (jb) { jb_obj_open(jb); jb_kv_str(jb, "op", "del"); jb_kv_u64(jb, "off", a->patches[i].off); jb_obj_close(jb); }
        }
    }
    if (jb) jb_arr_close(jb);

    /* Renames */
    if (jb) { jb_key(jb, "renames"); jb_arr_open(jb); }
    for (i = 0; b && i < b->nrenames; i++) {
        const ChronRename *ra = find_rename(a, b->renames[i].va);
        if (!ra) {
            d.renames_added++;
            if (jb) { jb_obj_open(jb); jb_kv_str(jb, "op", "add"); jb_kv_hex64(jb, "va", b->renames[i].va); jb_kv_str(jb, "name", b->renames[i].name); jb_obj_close(jb); }
        } else if (strcmp(ra->name, b->renames[i].name)) {
            d.renames_modified++;
            if (jb) { jb_obj_open(jb); jb_kv_str(jb, "op", "mod"); jb_kv_hex64(jb, "va", b->renames[i].va); jb_kv_str(jb, "from", ra->name); jb_kv_str(jb, "to", b->renames[i].name); jb_obj_close(jb); }
        }
    }
    for (i = 0; a && i < a->nrenames; i++) {
        if (!find_rename(b, a->renames[i].va)) {
            d.renames_removed++;
            if (jb) { jb_obj_open(jb); jb_kv_str(jb, "op", "del"); jb_kv_hex64(jb, "va", a->renames[i].va); jb_kv_str(jb, "name", a->renames[i].name); jb_obj_close(jb); }
        }
    }
    if (jb) jb_arr_close(jb);

    /* Comments */
    if (jb) { jb_key(jb, "comments"); jb_arr_open(jb); }
    for (i = 0; b && i < b->ncomments; i++) {
        const ChronComment *ca = find_comment(a, b->comments[i].va);
        if (!ca) {
            d.comments_added++;
            if (jb) { jb_obj_open(jb); jb_kv_str(jb, "op", "add"); jb_kv_hex64(jb, "va", b->comments[i].va); jb_kv_str(jb, "text", b->comments[i].text); jb_obj_close(jb); }
        } else if (strcmp(ca->text, b->comments[i].text)) {
            d.comments_modified++;
            if (jb) { jb_obj_open(jb); jb_kv_str(jb, "op", "mod"); jb_kv_hex64(jb, "va", b->comments[i].va); jb_kv_str(jb, "from", ca->text); jb_kv_str(jb, "to", b->comments[i].text); jb_obj_close(jb); }
        }
    }
    for (i = 0; a && i < a->ncomments; i++) {
        if (!find_comment(b, a->comments[i].va)) d.comments_removed++;
    }
    if (jb) jb_arr_close(jb);

    /* Protos */
    for (i = 0; b && i < b->nprotos; i++) {
        const ChronProto *pa = find_proto(a, b->protos[i].va);
        if (!pa) d.protos_added++;
        else if (strcmp(pa->sig, b->protos[i].sig)) d.protos_modified++;
    }
    for (i = 0; a && i < a->nprotos; i++) if (!find_proto(b, a->protos[i].va)) d.protos_removed++;

    /* Bookmarks */
    for (i = 0; b && i < b->nmarks; i++) if (!find_mark(a, b->marks[i].off)) d.marks_added++;
    for (i = 0; a && i < a->nmarks; i++) if (!find_mark(b, a->marks[i].off)) d.marks_removed++;

    /* Findings */
    if (jb) { jb_key(jb, "findings"); jb_arr_open(jb); }
    for (i = 0; b && i < b->nfindings; i++) {
        const ChronFinding *fa = find_finding(a, b->findings[i].id);
        if (!fa) {
            d.findings_added++;
            if (jb) { jb_obj_open(jb); jb_kv_str(jb, "op", "add"); jb_kv_i64(jb, "id", b->findings[i].id); jb_kv_str(jb, "title", b->findings[i].title); jb_obj_close(jb); }
        } else if (!finding_eq(fa, &b->findings[i])) {
            d.findings_modified++;
            if (jb) { jb_obj_open(jb); jb_kv_str(jb, "op", "mod"); jb_kv_i64(jb, "id", b->findings[i].id); jb_kv_i64(jb, "status", b->findings[i].status); jb_obj_close(jb); }
        }
    }
    for (i = 0; a && i < a->nfindings; i++) if (!find_finding(b, a->findings[i].id)) d.findings_removed++;
    if (jb) jb_arr_close(jb);

    /* Tasks */
    for (i = 0; b && i < b->ntasks; i++) {
        const ChronTaskSnap *ta = find_task(a, b->tasks[i].id);
        if (!ta) d.tasks_added++;
        else if (ta->status != b->tasks[i].status || strcmp(ta->assignee, b->tasks[i].assignee) || strcmp(ta->result, b->tasks[i].result))
            d.tasks_modified++;
    }
    for (i = 0; a && i < a->ntasks; i++) if (!find_task(b, a->tasks[i].id)) d.tasks_removed++;

    d.total_changes = d.patches_added + d.patches_modified + d.patches_removed +
                      d.renames_added + d.renames_modified + d.renames_removed +
                      d.comments_added + d.comments_modified + d.comments_removed +
                      d.protos_added + d.protos_modified + d.protos_removed +
                      d.marks_added + d.marks_removed +
                      d.findings_added + d.findings_modified + d.findings_removed +
                      d.tasks_added + d.tasks_modified + d.tasks_removed;

    if (jb) {
        jb_key(jb, "summary");
        jb_obj_open(jb);
        jb_kv_i64(jb, "total_changes", d.total_changes);
        jb_kv_i64(jb, "patches_added", d.patches_added);
        jb_kv_i64(jb, "patches_modified", d.patches_modified);
        jb_kv_i64(jb, "patches_removed", d.patches_removed);
        jb_kv_i64(jb, "renames_added", d.renames_added);
        jb_kv_i64(jb, "renames_modified", d.renames_modified);
        jb_kv_i64(jb, "comments_added", d.comments_added);
        jb_kv_i64(jb, "findings_added", d.findings_added);
        jb_kv_i64(jb, "findings_modified", d.findings_modified);
        jb_kv_i64(jb, "tasks_added", d.tasks_added);
        jb_kv_i64(jb, "tasks_modified", d.tasks_modified);
        jb_obj_close(jb);
        jb_obj_close(jb);
    }
    if (out) *out = d;
}

/* ---------------- 3-way semantic merge ---------------- */
#define PUSH_SNAP_ELEM(arr, cnt, cap, Type, val) do { \
    if ((cnt) >= (cap)) { \
        int nc_ = (cap) ? (cap) * 2 : 16; \
        Type *na_ = (Type *)realloc((arr), (size_t)nc_ * sizeof(Type)); \
        if (!na_) goto oom; \
        (arr) = na_; (cap) = nc_; \
    } \
    (arr)[(cnt)++] = (val); \
} while (0)

static void add_conflict(ChronMergeResult *res, int kind, uint64_t loc,
                         const char *ours, const char *theirs) {
    if (!res || res->nconflicts >= CHRON_MAX_CONFLICTS) return;
    res->conflicts[res->nconflicts].kind = kind;
    res->conflicts[res->nconflicts].loc = loc;
    snprintf(res->conflicts[res->nconflicts].ours, sizeof res->conflicts[0].ours, "%s", ours ? ours : "");
    snprintf(res->conflicts[res->nconflicts].theirs, sizeof res->conflicts[0].theirs, "%s", theirs ? theirs : "");
    res->nconflicts++;
}

static bool merge_snapshots_3way(const ChronSnapshot *base, const ChronSnapshot *ours,
                                 const ChronSnapshot *theirs, ChronMergeStrategy strat,
                                 ChronSnapshot *out, ChronMergeResult *res) {
    int p_cap = 0, r_cap = 0, c_cap = 0, pr_cap = 0, m_cap = 0, f_cap = 0, t_cap = 0;
    int i;
    chron_snapshot_init(out);

    /* 1. Patches: merge by file offset */
    for (i = 0; i < ours->npatches; i++) {
        const ChronPatch *o = &ours->patches[i];
        const ChronPatch *t = find_patch(theirs, o->off);
        const ChronPatch *b = find_patch(base, o->off);
        if (t) {
            if (o->val == t->val) {
                PUSH_SNAP_ELEM(out->patches, out->npatches, p_cap, ChronPatch, *o);
            } else if (b && o->val == b->val) {
                PUSH_SNAP_ELEM(out->patches, out->npatches, p_cap, ChronPatch, *t);
            } else if (b && t->val == b->val) {
                PUSH_SNAP_ELEM(out->patches, out->npatches, p_cap, ChronPatch, *o);
            } else {
                char os[32], ts[32];
                snprintf(os, sizeof os, "0x%02x", o->val);
                snprintf(ts, sizeof ts, "0x%02x", t->val);
                if (strat == CHRON_MERGE_OURS) PUSH_SNAP_ELEM(out->patches, out->npatches, p_cap, ChronPatch, *o);
                else if (strat == CHRON_MERGE_THEIRS) PUSH_SNAP_ELEM(out->patches, out->npatches, p_cap, ChronPatch, *t);
                else add_conflict(res, CONFLICT_PATCH, (uint64_t)o->off, os, ts);
            }
        } else {
            /* deleted in theirs? if unchanged from base, honor deletion */
            if (!(b && o->val == b->val))
                PUSH_SNAP_ELEM(out->patches, out->npatches, p_cap, ChronPatch, *o);
        }
    }
    for (i = 0; i < theirs->npatches; i++) {
        const ChronPatch *t = &theirs->patches[i];
        if (find_patch(ours, t->off)) continue;
        {
            const ChronPatch *b = find_patch(base, t->off);
            if (!(b && t->val == b->val))
                PUSH_SNAP_ELEM(out->patches, out->npatches, p_cap, ChronPatch, *t);
        }
    }

    /* 2. Renames: merge by VA */
    for (i = 0; i < ours->nrenames; i++) {
        const ChronRename *o = &ours->renames[i];
        const ChronRename *t = find_rename(theirs, o->va);
        const ChronRename *b = find_rename(base, o->va);
        if (t) {
            if (!strcmp(o->name, t->name)) PUSH_SNAP_ELEM(out->renames, out->nrenames, r_cap, ChronRename, *o);
            else if (b && !strcmp(o->name, b->name)) PUSH_SNAP_ELEM(out->renames, out->nrenames, r_cap, ChronRename, *t);
            else if (b && !strcmp(t->name, b->name)) PUSH_SNAP_ELEM(out->renames, out->nrenames, r_cap, ChronRename, *o);
            else if (strat == CHRON_MERGE_OURS) PUSH_SNAP_ELEM(out->renames, out->nrenames, r_cap, ChronRename, *o);
            else if (strat == CHRON_MERGE_THEIRS) PUSH_SNAP_ELEM(out->renames, out->nrenames, r_cap, ChronRename, *t);
            else add_conflict(res, CONFLICT_RENAME, o->va, o->name, t->name);
        } else {
            if (!(b && !strcmp(o->name, b->name)))
                PUSH_SNAP_ELEM(out->renames, out->nrenames, r_cap, ChronRename, *o);
        }
    }
    for (i = 0; i < theirs->nrenames; i++) {
        const ChronRename *t = &theirs->renames[i];
        if (find_rename(ours, t->va)) continue;
        {
            const ChronRename *b = find_rename(base, t->va);
            if (!(b && !strcmp(t->name, b->name)))
                PUSH_SNAP_ELEM(out->renames, out->nrenames, r_cap, ChronRename, *t);
        }
    }

    /* 3. Comments: merge by VA */
    for (i = 0; i < ours->ncomments; i++) {
        const ChronComment *o = &ours->comments[i];
        const ChronComment *t = find_comment(theirs, o->va);
        const ChronComment *b = find_comment(base, o->va);
        if (t) {
            if (!strcmp(o->text, t->text)) PUSH_SNAP_ELEM(out->comments, out->ncomments, c_cap, ChronComment, *o);
            else if (b && !strcmp(o->text, b->text)) PUSH_SNAP_ELEM(out->comments, out->ncomments, c_cap, ChronComment, *t);
            else if (b && !strcmp(t->text, b->text)) PUSH_SNAP_ELEM(out->comments, out->ncomments, c_cap, ChronComment, *o);
            else if (strat == CHRON_MERGE_OURS) PUSH_SNAP_ELEM(out->comments, out->ncomments, c_cap, ChronComment, *o);
            else if (strat == CHRON_MERGE_THEIRS) PUSH_SNAP_ELEM(out->comments, out->ncomments, c_cap, ChronComment, *t);
            else add_conflict(res, CONFLICT_COMMENT, o->va, o->text, t->text);
        } else {
            if (!(b && !strcmp(o->text, b->text)))
                PUSH_SNAP_ELEM(out->comments, out->ncomments, c_cap, ChronComment, *o);
        }
    }
    for (i = 0; i < theirs->ncomments; i++) {
        const ChronComment *t = &theirs->comments[i];
        if (find_comment(ours, t->va)) continue;
        {
            const ChronComment *b = find_comment(base, t->va);
            if (!(b && !strcmp(t->text, b->text)))
                PUSH_SNAP_ELEM(out->comments, out->ncomments, c_cap, ChronComment, *t);
        }
    }

    /* 4. Prototypes: merge by VA */
    for (i = 0; i < ours->nprotos; i++) {
        const ChronProto *o = &ours->protos[i];
        const ChronProto *t = find_proto(theirs, o->va);
        const ChronProto *b = find_proto(base, o->va);
        if (t) {
            if (!strcmp(o->sig, t->sig)) PUSH_SNAP_ELEM(out->protos, out->nprotos, pr_cap, ChronProto, *o);
            else if (b && !strcmp(o->sig, b->sig)) PUSH_SNAP_ELEM(out->protos, out->nprotos, pr_cap, ChronProto, *t);
            else if (b && !strcmp(t->sig, b->sig)) PUSH_SNAP_ELEM(out->protos, out->nprotos, pr_cap, ChronProto, *o);
            else if (strat == CHRON_MERGE_OURS) PUSH_SNAP_ELEM(out->protos, out->nprotos, pr_cap, ChronProto, *o);
            else if (strat == CHRON_MERGE_THEIRS) PUSH_SNAP_ELEM(out->protos, out->nprotos, pr_cap, ChronProto, *t);
            else add_conflict(res, CONFLICT_PROTO, o->va, o->sig, t->sig);
        } else {
            if (!(b && !strcmp(o->sig, b->sig)))
                PUSH_SNAP_ELEM(out->protos, out->nprotos, pr_cap, ChronProto, *o);
        }
    }
    for (i = 0; i < theirs->nprotos; i++) {
        const ChronProto *t = &theirs->protos[i];
        if (find_proto(ours, t->va)) continue;
        {
            const ChronProto *b = find_proto(base, t->va);
            if (!(b && !strcmp(t->sig, b->sig)))
                PUSH_SNAP_ELEM(out->protos, out->nprotos, pr_cap, ChronProto, *t);
        }
    }

    /* 5. Bookmarks: union by offset */
    for (i = 0; i < ours->nmarks; i++)
        PUSH_SNAP_ELEM(out->marks, out->nmarks, m_cap, ChronMark, ours->marks[i]);
    for (i = 0; i < theirs->nmarks; i++)
        if (!find_mark(ours, theirs->marks[i].off))
            PUSH_SNAP_ELEM(out->marks, out->nmarks, m_cap, ChronMark, theirs->marks[i]);

    /* 6. Findings: semantic merge (review/verification beats hypothesis; new findings from different agents re-ID if ID collides!) */
    {
        int max_id = 0;
        for (i = 0; i < ours->nfindings; i++) if (ours->findings[i].id > max_id) max_id = ours->findings[i].id;
        for (i = 0; i < theirs->nfindings; i++) if (theirs->findings[i].id > max_id) max_id = theirs->findings[i].id;

        for (i = 0; i < ours->nfindings; i++) {
            const ChronFinding *o = &ours->findings[i];
            const ChronFinding *t = find_finding(theirs, o->id);
            const ChronFinding *b = find_finding(base, o->id);
            if (!t) {
                PUSH_SNAP_ELEM(out->findings, out->nfindings, f_cap, ChronFinding, *o);
            } else if (finding_eq(o, t)) {
                PUSH_SNAP_ELEM(out->findings, out->nfindings, f_cap, ChronFinding, *o);
            } else if (b && finding_eq(o, b)) {
                PUSH_SNAP_ELEM(out->findings, out->nfindings, f_cap, ChronFinding, *t);
            } else if (b && finding_eq(t, b)) {
                PUSH_SNAP_ELEM(out->findings, out->nfindings, f_cap, ChronFinding, *o);
            } else if (!b && (o->va != t->va || strcmp(o->title, t->title))) {
                /* Two distinct findings created independently with the same auto-increment ID: keep BOTH! */
                ChronFinding tcopy = *t;
                tcopy.id = ++max_id;
                PUSH_SNAP_ELEM(out->findings, out->nfindings, f_cap, ChronFinding, *o);
                PUSH_SNAP_ELEM(out->findings, out->nfindings, f_cap, ChronFinding, tcopy);
            } else {
                /* Prefer verified/reviewed state if one side verified it */
                if (t->status == 1 && o->status == 0)
                    PUSH_SNAP_ELEM(out->findings, out->nfindings, f_cap, ChronFinding, *t);
                else if (o->status == 1 && t->status == 0)
                    PUSH_SNAP_ELEM(out->findings, out->nfindings, f_cap, ChronFinding, *o);
                else if (strat == CHRON_MERGE_OURS)
                    PUSH_SNAP_ELEM(out->findings, out->nfindings, f_cap, ChronFinding, *o);
                else if (strat == CHRON_MERGE_THEIRS)
                    PUSH_SNAP_ELEM(out->findings, out->nfindings, f_cap, ChronFinding, *t);
                else
                    add_conflict(res, CONFLICT_FINDING, (uint64_t)o->id, o->title, t->title);
            }
        }
        for (i = 0; i < theirs->nfindings; i++) {
            const ChronFinding *t = &theirs->findings[i];
            if (find_finding(ours, t->id)) continue;
            PUSH_SNAP_ELEM(out->findings, out->nfindings, f_cap, ChronFinding, *t);
        }
    }

    /* 7. Tasks: merge by ID (higher progress status wins; distinct colliding IDs re-ID) */
    {
        int max_tid = 0;
        for (i = 0; i < ours->ntasks; i++) if (ours->tasks[i].id > max_tid) max_tid = ours->tasks[i].id;
        for (i = 0; i < theirs->ntasks; i++) if (theirs->tasks[i].id > max_tid) max_tid = theirs->tasks[i].id;
        for (i = 0; i < ours->ntasks; i++) {
            const ChronTaskSnap *o = &ours->tasks[i];
            const ChronTaskSnap *t = find_task(theirs, o->id);
            const ChronTaskSnap *b = find_task(base, o->id);
            if (!t) {
                PUSH_SNAP_ELEM(out->tasks, out->ntasks, t_cap, ChronTaskSnap, *o);
            } else if (!b && strcmp(o->title, t->title)) {
                ChronTaskSnap tc = *t;
                tc.id = ++max_tid;
                PUSH_SNAP_ELEM(out->tasks, out->ntasks, t_cap, ChronTaskSnap, *o);
                PUSH_SNAP_ELEM(out->tasks, out->ntasks, t_cap, ChronTaskSnap, tc);
            } else {
                const ChronTaskSnap *win = (t->status > o->status) ? t : o;
                PUSH_SNAP_ELEM(out->tasks, out->ntasks, t_cap, ChronTaskSnap, *win);
            }
        }
        for (i = 0; i < theirs->ntasks; i++) {
            if (!find_task(ours, theirs->tasks[i].id))
                PUSH_SNAP_ELEM(out->tasks, out->ntasks, t_cap, ChronTaskSnap, theirs->tasks[i]);
        }
    }

    if (res->nconflicts > 0) {
        chron_snapshot_free(out);
        snprintf(res->error, sizeof res->error, "%d semantic conflict(s) detected; resolve with strategy=ours|theirs",
                 res->nconflicts);
        return false;
    }
    chron_snapshot_canonicalize(out);
    return true;
oom:
    chron_snapshot_free(out);
    snprintf(res->error, sizeof res->error, "out of memory during merge");
    return false;
}

bool chron_merge(ChronRepo *r, const char *source_ref,
                 const char *author, const char *role,
                 ChronMergeStrategy strategy, const char *message,
                 ChronSnapshot *out_merged_snap, ChronMergeResult *res) {
    ChronMergeResult local_res;
    int ours_i, theirs_i, base_i;
    ChronSnapshot empty_base, merged;
    char msg[256];
    if (!res) res = &local_res;
    memset(res, 0, sizeof *res);
    if (!r || !source_ref || !source_ref[0]) {
        snprintf(res->error, sizeof res->error, "missing source ref");
        return false;
    }
    ours_i = chron_resolve_ref(r, "HEAD");
    theirs_i = chron_resolve_ref(r, source_ref);
    if (theirs_i < 0) {
        snprintf(res->error, sizeof res->error, "source ref '%s' not found", source_ref);
        return false;
    }
    if (ours_i < 0) {
        /* empty HEAD: fast-forward directly to theirs */
        snprintf(r->head_commit, sizeof r->head_commit, "%s", r->commits[theirs_i].id);
        if (r->head_branch[0]) ensure_branch_slot(r, r->head_branch, r->head_commit, author, "");
        res->ok = true; res->fast_forward = true;
        snprintf(res->merge_commit_id, sizeof res->merge_commit_id, "%s", r->head_commit);
        if (out_merged_snap) chron_snapshot_clone(&r->commits[theirs_i].snap, out_merged_snap);
        return true;
    }
    if (ours_i == theirs_i || chron_is_ancestor(r, theirs_i, ours_i)) {
        res->ok = true; res->already_up_to_date = true;
        snprintf(res->merge_commit_id, sizeof res->merge_commit_id, "%s", r->commits[ours_i].id);
        if (out_merged_snap) chron_snapshot_clone(&r->commits[ours_i].snap, out_merged_snap);
        return true;
    }
    if (chron_is_ancestor(r, ours_i, theirs_i)) {
        /* clean fast-forward */
        snprintf(r->head_commit, sizeof r->head_commit, "%s", r->commits[theirs_i].id);
        if (r->head_branch[0]) ensure_branch_slot(r, r->head_branch, r->head_commit, author, "");
        res->ok = true; res->fast_forward = true;
        snprintf(res->merge_commit_id, sizeof res->merge_commit_id, "%s", r->head_commit);
        if (out_merged_snap) chron_snapshot_clone(&r->commits[theirs_i].snap, out_merged_snap);
        return true;
    }
    base_i = chron_lca(r, ours_i, theirs_i);
    chron_snapshot_init(&empty_base);
    if (base_i >= 0) snprintf(res->base_commit_id, sizeof res->base_commit_id, "%s", r->commits[base_i].id);
    if (!merge_snapshots_3way(base_i >= 0 ? &r->commits[base_i].snap : &empty_base,
                              &r->commits[ours_i].snap, &r->commits[theirs_i].snap,
                              strategy, &merged, res)) {
        return false;
    }
    if (message && message[0]) snprintf(msg, sizeof msg, "%s", message);
    else snprintf(msg, sizeof msg, "merge '%s' into '%s'", source_ref, r->head_branch[0] ? r->head_branch : "HEAD");

    if (!make_commit_internal(r, &merged, r->commits[ours_i].id, r->commits[theirs_i].id,
                              author, role, msg, r->commits[ours_i].focus_va, res->merge_commit_id)) {
        chron_snapshot_free(&merged);
        snprintf(res->error, sizeof res->error, "failed to record merge commit");
        return false;
    }
    res->ok = true;
    if (out_merged_snap) *out_merged_snap = merged;
    else chron_snapshot_free(&merged);
    return true;
}

/* ---------------- Bundle export / import (collaboration across space) ---------------- */
void chron_export_bundle_json(const ChronRepo *r, JsonBuf *jb) {
    int i;
    jb_obj_open(jb);
    jb_kv_str(jb, "format", "scalpel-chronicle-v1");
    jb_kv_str(jb, "repo_id", r->repo_id);
    jb_kv_str(jb, "binary_sha256", r->binary_sha256);
    jb_kv_str(jb, "binary_name", r->binary_name);
    jb_kv_str(jb, "head_branch", r->head_branch);
    jb_kv_str(jb, "head_commit", r->head_commit);
    jb_kv_u64(jb, "lamport", r->lamport);

    jb_key(jb, "branches");
    jb_arr_open(jb);
    for (i = 0; i < r->nbranches; i++) {
        jb_obj_open(jb);
        jb_kv_str(jb, "name", r->branches[i].name);
        jb_kv_str(jb, "tip", r->branches[i].tip);
        jb_kv_str(jb, "owner", r->branches[i].owner);
        jb_kv_str(jb, "desc", r->branches[i].desc);
        jb_kv_i64(jb, "created_at", r->branches[i].created_at);
        jb_obj_close(jb);
    }
    jb_arr_close(jb);

    jb_key(jb, "tags");
    jb_arr_open(jb);
    for (i = 0; i < r->ntags; i++) {
        jb_obj_open(jb);
        jb_kv_str(jb, "name", r->tags[i].name);
        jb_kv_str(jb, "commit_id", r->tags[i].commit_id);
        jb_kv_str(jb, "author", r->tags[i].author);
        jb_kv_str(jb, "note", r->tags[i].note);
        jb_kv_i64(jb, "created_at", r->tags[i].created_at);
        jb_obj_close(jb);
    }
    jb_arr_close(jb);

    jb_key(jb, "commits");
    jb_arr_open(jb);
    for (i = 0; i < r->ncommits; i++) {
        const ChronCommit *c = &r->commits[i];
        jb_obj_open(jb);
        jb_kv_str(jb, "id", c->id);
        jb_kv_str(jb, "parent1", c->parent1);
        jb_kv_str(jb, "parent2", c->parent2);
        jb_kv_str(jb, "tree_hash", c->tree_hash);
        jb_kv_str(jb, "branch", c->branch);
        jb_kv_str(jb, "author", c->author);
        jb_kv_str(jb, "role", c->role);
        jb_kv_str(jb, "message", c->message);
        jb_kv_i64(jb, "timestamp", c->timestamp);
        jb_kv_u64(jb, "lamport", c->lamport);
        jb_kv_hex64(jb, "focus_va", c->focus_va);
        jb_key(jb, "snapshot");
        emit_snapshot_json(&c->snap, jb);
        jb_obj_close(jb);
    }
    jb_arr_close(jb);
    jb_obj_close(jb);
}

bool chron_import_bundle_json(ChronRepo *r, const JsonVal *root,
                              const char *peer_name, bool force_binary,
                              ChronSyncStats *stats) {
    ChronSyncStats local;
    const char *fmt, *rsha;
    const JsonVal *commits, *branches, *tags;
    uint64_t rlam;
    int i;
    if (!stats) stats = &local;
    memset(stats, 0, sizeof *stats);
    if (!r || !root || root->type != JSON_OBJ) {
        snprintf(stats->error, sizeof stats->error, "invalid Chronicle bundle JSON");
        return false;
    }
    fmt = json_get_str(root, "format", "");
    if (strcmp(fmt, "scalpel-chronicle-v1")) {
        snprintf(stats->error, sizeof stats->error, "unsupported bundle format '%s'", fmt);
        return false;
    }
    rsha = json_get_str(root, "binary_sha256", "");
    if (!force_binary && r->binary_sha256[0] && rsha[0] && strcmp(r->binary_sha256, rsha)) {
        stats->binary_mismatch = true;
        snprintf(stats->error, sizeof stats->error, "binary SHA-256 mismatch (local %.12s != remote %.12s)",
                 r->binary_sha256, rsha);
        return false;
    }
    if (!r->binary_sha256[0] && rsha[0])
        snprintf(r->binary_sha256, sizeof r->binary_sha256, "%s", rsha);

    rlam = json_get_u64(root, "lamport", 0);
    if (rlam > r->lamport) r->lamport = rlam;

    /* 1. Import commits (content-addressed deduplication!) */
    commits = json_obj_get(root, "commits");
    if (commits && commits->type == JSON_ARR) {
        for (i = 0; i < commits->u.arr.count; i++) {
            const JsonVal *co = commits->u.arr.items[i];
            const char *cid;
            ChronCommit c;
            if (!co || co->type != JSON_OBJ) continue;
            cid = json_get_str(co, "id", "");
            if (!cid[0]) continue;
            if (find_commit_exact(r, cid) >= 0) { stats->commits_duplicate++; continue; }
            memset(&c, 0, sizeof c);
            snprintf(c.id, sizeof c.id, "%s", cid);
            snprintf(c.parent1, sizeof c.parent1, "%s", json_get_str(co, "parent1", ""));
            snprintf(c.parent2, sizeof c.parent2, "%s", json_get_str(co, "parent2", ""));
            snprintf(c.tree_hash, sizeof c.tree_hash, "%s", json_get_str(co, "tree_hash", ""));
            snprintf(c.branch, sizeof c.branch, "%s", json_get_str(co, "branch", "main"));
            snprintf(c.author, sizeof c.author, "%s", json_get_str(co, "author", "peer"));
            snprintf(c.role, sizeof c.role, "%s", json_get_str(co, "role", "analyst"));
            snprintf(c.message, sizeof c.message, "%s", json_get_str(co, "message", ""));
            c.timestamp = json_get_i64(co, "timestamp", 0);
            c.lamport = json_get_u64(co, "lamport", 0);
            if (c.lamport > r->lamport) r->lamport = c.lamport;
            json_get_addr(co, "focus_va", &c.focus_va);
            if (!parse_snapshot_json(json_obj_get(co, "snapshot"), &c.snap)) continue;
            if (append_commit_raw(r, &c) >= 0) stats->commits_imported++;
            chron_snapshot_free(&c.snap);
        }
    }

    /* 2. Import branches: fast-forward matching branches if ancestor, else create remote tracking branch */
    branches = json_obj_get(root, "branches");
    if (branches && branches->type == JSON_ARR) {
        for (i = 0; i < branches->u.arr.count; i++) {
            const JsonVal *bo = branches->u.arr.items[i];
            const char *bname, *btip, *bowner, *bdesc;
            int local_bi, local_ci, remote_ci;
            if (!bo || bo->type != JSON_OBJ) continue;
            bname = json_get_str(bo, "name", "");
            btip = json_get_str(bo, "tip", "");
            bowner = json_get_str(bo, "owner", "peer");
            bdesc = json_get_str(bo, "desc", "");
            if (!bname[0] || !btip[0]) continue;
            remote_ci = find_commit_exact(r, btip);
            if (remote_ci < 0) continue;
            local_bi = chron_find_branch(r, bname);
            if (local_bi < 0) {
                if (ensure_branch_slot(r, bname, btip, bowner, bdesc)) stats->branches_created++;
            } else {
                local_ci = find_commit_exact(r, r->branches[local_bi].tip);
                if (local_ci < 0 || (local_ci != remote_ci && chron_is_ancestor(r, local_ci, remote_ci))) {
                    snprintf(r->branches[local_bi].tip, sizeof r->branches[local_bi].tip, "%s", btip);
                    if (!strcmp(r->head_branch, bname))
                        snprintf(r->head_commit, sizeof r->head_commit, "%s", btip);
                    stats->branches_updated++;
                } else if (local_ci != remote_ci && !chron_is_ancestor(r, remote_ci, local_ci)) {
                    /* Diverged timeline from another agent/space: preserve under peer/<name>/<branch> */
                    char rname[64];
                    snprintf(rname, sizeof rname, "peer/%s/%s",
                             (peer_name && peer_name[0]) ? peer_name : "remote", bname);
                    if (ensure_branch_slot(r, rname, btip, bowner, "diverged remote timeline"))
                        stats->branches_created++;
                }
            }
        }
    }

    /* 3. Import tags */
    tags = json_obj_get(root, "tags");
    if (tags && tags->type == JSON_ARR) {
        for (i = 0; i < tags->u.arr.count; i++) {
            const JsonVal *to = tags->u.arr.items[i];
            const char *tname, *tcid;
            if (!to || to->type != JSON_OBJ) continue;
            tname = json_get_str(to, "name", "");
            tcid = json_get_str(to, "commit_id", "");
            if (!tname[0] || !tcid[0] || chron_find_tag(r, tname) >= 0) continue;
            if (chron_create_tag(r, tname, tcid, json_get_str(to, "author", "peer"),
                                 json_get_str(to, "note", ""), NULL, 0))
                stats->tags_imported++;
        }
    }

    /* If local HEAD was empty and remote had a HEAD, adopt it */
    if (!r->head_commit[0]) {
        const char *rhc = json_get_str(root, "head_commit", "");
        const char *rhb = json_get_str(root, "head_branch", "main");
        if (rhc[0] && find_commit_exact(r, rhc) >= 0) {
            snprintf(r->head_commit, sizeof r->head_commit, "%s", rhc);
            snprintf(r->head_branch, sizeof r->head_branch, "%s", rhb);
        }
    }
    return true;
}

bool chron_save_file(const ChronRepo *r, const char *path) {
    JsonBuf jb;
    char tmp[600];
    FILE *f;
    if (!r || !path || !path[0]) return false;
    jb_init(&jb);
    chron_export_bundle_json(r, &jb);
    if (jb.oom) { jb_free(&jb); return false; }
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    f = fopen(tmp, "wb");
    if (!f) { jb_free(&jb); return false; }
    if (jb.len > 0 && fwrite(jb_str_data(&jb), 1, jb.len, f) != jb.len) {
        fclose(f); remove(tmp); jb_free(&jb); return false;
    }
    jb_free(&jb);
    if (fclose(f) != 0) { remove(tmp); return false; }
    if (rename(tmp, path) != 0) {
        remove(path);
        if (rename(tmp, path) != 0) { remove(tmp); return false; }
    }
    return true;
}

bool chron_load_file(ChronRepo *r, const char *path) {
    FILE *f;
    long sz;
    char *buf;
    JsonVal *v;
    ChronSyncStats st;
    bool ok;
    if (!r || !path || !path[0]) return false;
    f = fopen(path, "rb");
    if (!f) return false;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return false; }
    sz = ftell(f);
    if (sz <= 0 || sz > 64 * 1024 * 1024) { fclose(f); return false; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return false; }
    buf = (char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return false; }
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) { free(buf); fclose(f); return false; }
    buf[sz] = '\0';
    fclose(f);
    v = json_parse(buf, (size_t)sz, NULL, 0);
    free(buf);
    if (!v) return false;
    ok = chron_import_bundle_json(r, v, "disk", false, &st);
    json_free(v);
    return ok;
}
