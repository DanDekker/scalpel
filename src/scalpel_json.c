/* scalpel_json.c - first-party C99 JSON parser and growable builder. */
#include "scalpel_json.h"
#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define JSON_MAX_DEPTH 64

/* ---------------- parser ---------------- */
typedef struct {
    const char *s;
    size_t      len;
    size_t      pos;
    int         depth;
    char       *err;
    size_t      err_cap;
} Parser;

static void set_err(Parser *p, const char *msg) {
    if (p->err && p->err_cap > 0 && !p->err[0])
        snprintf(p->err, p->err_cap, "%s at byte %zu", msg, p->pos);
}

static void skip_ws(Parser *p) {
    while (p->pos < p->len) {
        char c = p->s[p->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') p->pos++;
        else break;
    }
}

static JsonVal *val_new(JsonType t) {
    JsonVal *v = (JsonVal *)calloc(1, sizeof(JsonVal));
    if (v) v->type = t;
    return v;
}

void json_free(JsonVal *v) {
    int i;
    if (!v) return;
    switch (v->type) {
    case JSON_STR:
        free(v->u.str.s);
        break;
    case JSON_ARR:
        for (i = 0; i < v->u.arr.count; i++) json_free(v->u.arr.items[i]);
        free(v->u.arr.items);
        break;
    case JSON_OBJ:
        for (i = 0; i < v->u.obj.count; i++) {
            free(v->u.obj.pairs[i].key);
            json_free(v->u.obj.pairs[i].val);
        }
        free(v->u.obj.pairs);
        break;
    default:
        break;
    }
    free(v);
}

static int hex4(const char *s) {
    int i, v = 0;
    for (i = 0; i < 4; i++) {
        int c = (unsigned char)s[i];
        int d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else return -1;
        v = (v << 4) | d;
    }
    return v;
}

static bool buf_push(char **buf, size_t *len, size_t *cap, char c) {
    if (*len + 2 > *cap) {
        size_t nc = *cap ? (*cap * 2) : 64;
        char *nb;
        if (nc < *len + 2) nc = *len + 2;
        nb = (char *)realloc(*buf, nc);
        if (!nb) return false;
        *buf = nb;
        *cap = nc;
    }
    (*buf)[(*len)++] = c;
    (*buf)[*len] = '\0';
    return true;
}

static bool buf_push_utf8(char **buf, size_t *len, size_t *cap, uint32_t cp) {
    if (cp < 0x80u) {
        return buf_push(buf, len, cap, (char)cp);
    } else if (cp < 0x800u) {
        return buf_push(buf, len, cap, (char)(0xC0u | (cp >> 6))) &&
               buf_push(buf, len, cap, (char)(0x80u | (cp & 0x3Fu)));
    } else if (cp < 0x10000u) {
        return buf_push(buf, len, cap, (char)(0xE0u | (cp >> 12))) &&
               buf_push(buf, len, cap, (char)(0x80u | ((cp >> 6) & 0x3Fu))) &&
               buf_push(buf, len, cap, (char)(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0x10FFFFu) {
        return buf_push(buf, len, cap, (char)(0xF0u | (cp >> 18))) &&
               buf_push(buf, len, cap, (char)(0x80u | ((cp >> 12) & 0x3Fu))) &&
               buf_push(buf, len, cap, (char)(0x80u | ((cp >> 6) & 0x3Fu))) &&
               buf_push(buf, len, cap, (char)(0x80u | (cp & 0x3Fu)));
    }
    return false;
}

static bool parse_raw_string(Parser *p, char **out_s, size_t *out_len) {
    char *buf = NULL;
    size_t len = 0, cap = 0;
    if (p->pos >= p->len || p->s[p->pos] != '"') {
        set_err(p, "expected '\"'");
        return false;
    }
    p->pos++; /* skip opening quote */
    buf = (char *)malloc(32);
    if (!buf) { set_err(p, "out of memory"); return false; }
    buf[0] = '\0';
    cap = 32;
    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->s[p->pos++];
        if (c == '"') {
            *out_s = buf;
            if (out_len) *out_len = len;
            return true;
        }
        if (c < 0x20u) {
            free(buf);
            set_err(p, "unescaped control character in string");
            return false;
        }
        if (c == '\\') {
            char e;
            if (p->pos >= p->len) { free(buf); set_err(p, "truncated escape"); return false; }
            e = p->s[p->pos++];
            switch (e) {
            case '"':  if (!buf_push(&buf, &len, &cap, '"'))  goto oom; break;
            case '\\': if (!buf_push(&buf, &len, &cap, '\\')) goto oom; break;
            case '/':  if (!buf_push(&buf, &len, &cap, '/'))  goto oom; break;
            case 'b':  if (!buf_push(&buf, &len, &cap, '\b')) goto oom; break;
            case 'f':  if (!buf_push(&buf, &len, &cap, '\f')) goto oom; break;
            case 'n':  if (!buf_push(&buf, &len, &cap, '\n')) goto oom; break;
            case 'r':  if (!buf_push(&buf, &len, &cap, '\r')) goto oom; break;
            case 't':  if (!buf_push(&buf, &len, &cap, '\t')) goto oom; break;
            case 'u': {
                int h1;
                uint32_t cp;
                if (p->pos + 4 > p->len) { free(buf); set_err(p, "truncated \\u escape"); return false; }
                h1 = hex4(p->s + p->pos);
                if (h1 < 0) { free(buf); set_err(p, "invalid \\u hex"); return false; }
                p->pos += 4;
                cp = (uint32_t)h1;
                /* UTF-16 surrogate pair */
                if (cp >= 0xD800u && cp <= 0xDBFFu &&
                    p->pos + 6 <= p->len && p->s[p->pos] == '\\' && p->s[p->pos + 1] == 'u') {
                    int h2 = hex4(p->s + p->pos + 2);
                    if (h2 >= 0xDC00 && h2 <= 0xDFFF) {
                        p->pos += 6;
                        cp = 0x10000u + (((cp - 0xD800u) << 10) | ((uint32_t)h2 - 0xDC00u));
                    }
                }
                if (!buf_push_utf8(&buf, &len, &cap, cp)) goto oom;
                break;
            }
            default:
                free(buf);
                set_err(p, "unknown escape sequence");
                return false;
            }
        } else {
            if (!buf_push(&buf, &len, &cap, (char)c)) goto oom;
        }
    }
    free(buf);
    set_err(p, "unterminated string");
    return false;
oom:
    free(buf);
    set_err(p, "out of memory");
    return false;
}

static JsonVal *parse_val(Parser *p);

static JsonVal *parse_array(Parser *p) {
    JsonVal *v;
    if (++p->depth > JSON_MAX_DEPTH) { set_err(p, "max nesting depth exceeded"); return NULL; }
    v = val_new(JSON_ARR);
    if (!v) { set_err(p, "out of memory"); return NULL; }
    p->pos++; /* '[' */
    skip_ws(p);
    if (p->pos < p->len && p->s[p->pos] == ']') {
        p->pos++;
        p->depth--;
        return v;
    }
    for (;;) {
        JsonVal *item;
        skip_ws(p);
        item = parse_val(p);
        if (!item) { json_free(v); return NULL; }
        if (v->u.arr.count >= v->u.arr.cap) {
            int nc = v->u.arr.cap ? v->u.arr.cap * 2 : 8;
            JsonVal **ni = (JsonVal **)realloc(v->u.arr.items, (size_t)nc * sizeof(JsonVal *));
            if (!ni) { json_free(item); json_free(v); set_err(p, "out of memory"); return NULL; }
            v->u.arr.items = ni;
            v->u.arr.cap = nc;
        }
        v->u.arr.items[v->u.arr.count++] = item;
        skip_ws(p);
        if (p->pos >= p->len) { json_free(v); set_err(p, "unterminated array"); return NULL; }
        if (p->s[p->pos] == ']') { p->pos++; p->depth--; return v; }
        if (p->s[p->pos] != ',') { json_free(v); set_err(p, "expected ',' or ']'"); return NULL; }
        p->pos++;
    }
}

static JsonVal *parse_object(Parser *p) {
    JsonVal *v;
    if (++p->depth > JSON_MAX_DEPTH) { set_err(p, "max nesting depth exceeded"); return NULL; }
    v = val_new(JSON_OBJ);
    if (!v) { set_err(p, "out of memory"); return NULL; }
    p->pos++; /* '{' */
    skip_ws(p);
    if (p->pos < p->len && p->s[p->pos] == '}') {
        p->pos++;
        p->depth--;
        return v;
    }
    for (;;) {
        char *key = NULL;
        JsonVal *val = NULL;
        skip_ws(p);
        if (!parse_raw_string(p, &key, NULL)) { json_free(v); return NULL; }
        skip_ws(p);
        if (p->pos >= p->len || p->s[p->pos] != ':') {
            free(key); json_free(v); set_err(p, "expected ':'"); return NULL;
        }
        p->pos++;
        skip_ws(p);
        val = parse_val(p);
        if (!val) { free(key); json_free(v); return NULL; }
        if (v->u.obj.count >= v->u.obj.cap) {
            int nc = v->u.obj.cap ? v->u.obj.cap * 2 : 8;
            JsonPair *np = (JsonPair *)realloc(v->u.obj.pairs, (size_t)nc * sizeof(JsonPair));
            if (!np) { free(key); json_free(val); json_free(v); set_err(p, "out of memory"); return NULL; }
            v->u.obj.pairs = np;
            v->u.obj.cap = nc;
        }
        v->u.obj.pairs[v->u.obj.count].key = key;
        v->u.obj.pairs[v->u.obj.count].val = val;
        v->u.obj.count++;
        skip_ws(p);
        if (p->pos >= p->len) { json_free(v); set_err(p, "unterminated object"); return NULL; }
        if (p->s[p->pos] == '}') { p->pos++; p->depth--; return v; }
        if (p->s[p->pos] != ',') { json_free(v); set_err(p, "expected ',' or '}'"); return NULL; }
        p->pos++;
    }
}

static JsonVal *parse_number(Parser *p) {
    size_t start = p->pos;
    char tmp[128];
    size_t n;
    char *end = NULL;
    double d;
    JsonVal *v;
    if (p->pos < p->len && p->s[p->pos] == '-') p->pos++;
    if (p->pos >= p->len) { set_err(p, "invalid number"); return NULL; }
    if (p->s[p->pos] == '0') {
        p->pos++;
    } else if (p->s[p->pos] >= '1' && p->s[p->pos] <= '9') {
        while (p->pos < p->len && isdigit((unsigned char)p->s[p->pos])) p->pos++;
    } else {
        set_err(p, "invalid number");
        return NULL;
    }
    if (p->pos < p->len && p->s[p->pos] == '.') {
        p->pos++;
        if (p->pos >= p->len || !isdigit((unsigned char)p->s[p->pos])) {
            set_err(p, "invalid fraction");
            return NULL;
        }
        while (p->pos < p->len && isdigit((unsigned char)p->s[p->pos])) p->pos++;
    }
    if (p->pos < p->len && (p->s[p->pos] == 'e' || p->s[p->pos] == 'E')) {
        p->pos++;
        if (p->pos < p->len && (p->s[p->pos] == '+' || p->s[p->pos] == '-')) p->pos++;
        if (p->pos >= p->len || !isdigit((unsigned char)p->s[p->pos])) {
            set_err(p, "invalid exponent");
            return NULL;
        }
        while (p->pos < p->len && isdigit((unsigned char)p->s[p->pos])) p->pos++;
    }
    n = p->pos - start;
    if (n >= sizeof tmp) { set_err(p, "number too long"); return NULL; }
    memcpy(tmp, p->s + start, n);
    tmp[n] = '\0';
    d = strtod(tmp, &end);
    if (!end || *end != '\0' || isnan(d) || isinf(d)) {
        set_err(p, "number overflow");
        return NULL;
    }
    v = val_new(JSON_NUM);
    if (!v) { set_err(p, "out of memory"); return NULL; }
    v->u.num = d;
    return v;
}

static JsonVal *parse_val(Parser *p) {
    char c;
    skip_ws(p);
    if (p->pos >= p->len) { set_err(p, "unexpected end of input"); return NULL; }
    c = p->s[p->pos];
    if (c == '{') return parse_object(p);
    if (c == '[') return parse_array(p);
    if (c == '"') {
        char *s = NULL;
        size_t slen = 0;
        JsonVal *v;
        if (!parse_raw_string(p, &s, &slen)) return NULL;
        v = val_new(JSON_STR);
        if (!v) { free(s); set_err(p, "out of memory"); return NULL; }
        v->u.str.s = s;
        v->u.str.len = slen;
        return v;
    }
    if (c == 't' && p->pos + 4 <= p->len && !memcmp(p->s + p->pos, "true", 4)) {
        JsonVal *v = val_new(JSON_BOOL);
        if (!v) { set_err(p, "out of memory"); return NULL; }
        v->u.b = true;
        p->pos += 4;
        return v;
    }
    if (c == 'f' && p->pos + 5 <= p->len && !memcmp(p->s + p->pos, "false", 5)) {
        JsonVal *v = val_new(JSON_BOOL);
        if (!v) { set_err(p, "out of memory"); return NULL; }
        v->u.b = false;
        p->pos += 5;
        return v;
    }
    if (c == 'n' && p->pos + 4 <= p->len && !memcmp(p->s + p->pos, "null", 4)) {
        JsonVal *v = val_new(JSON_NULL);
        if (!v) { set_err(p, "out of memory"); return NULL; }
        p->pos += 4;
        return v;
    }
    if (c == '-' || (c >= '0' && c <= '9')) return parse_number(p);
    set_err(p, "unexpected token");
    return NULL;
}

JsonVal *json_parse(const char *src, size_t len, char *err, size_t err_cap) {
    Parser p;
    JsonVal *v;
    if (err && err_cap > 0) err[0] = '\0';
    if (!src || len == 0) {
        if (err && err_cap > 0) snprintf(err, err_cap, "empty input");
        return NULL;
    }
    memset(&p, 0, sizeof p);
    p.s = src;
    p.len = len;
    p.err = err;
    p.err_cap = err_cap;
    v = parse_val(&p);
    if (!v) return NULL;
    skip_ws(&p);
    if (p.pos != p.len) {
        set_err(&p, "trailing characters after JSON value");
        json_free(v);
        return NULL;
    }
    return v;
}

/* ---------------- accessors ---------------- */
const JsonVal *json_obj_get(const JsonVal *obj, const char *key) {
    int i;
    if (!obj || obj->type != JSON_OBJ || !key) return NULL;
    /* last matching key wins per common JSON convention */
    for (i = obj->u.obj.count - 1; i >= 0; i--) {
        if (!strcmp(obj->u.obj.pairs[i].key, key))
            return obj->u.obj.pairs[i].val;
    }
    return NULL;
}

const char *json_get_str(const JsonVal *obj, const char *key, const char *def) {
    const JsonVal *v = json_obj_get(obj, key);
    return (v && v->type == JSON_STR && v->u.str.s) ? v->u.str.s : def;
}

int64_t json_get_i64(const JsonVal *obj, const char *key, int64_t def) {
    const JsonVal *v = json_obj_get(obj, key);
    if (!v || v->type != JSON_NUM) return def;
    return (int64_t)v->u.num;
}

uint64_t json_get_u64(const JsonVal *obj, const char *key, uint64_t def) {
    const JsonVal *v = json_obj_get(obj, key);
    if (!v) return def;
    if (v->type == JSON_NUM && v->u.num >= 0.0) return (uint64_t)v->u.num;
    if (v->type == JSON_STR && v->u.str.s) {
        uint64_t out = 0;
        if (json_get_addr(obj, key, &out)) return out;
    }
    return def;
}

double json_get_num(const JsonVal *obj, const char *key, double def) {
    const JsonVal *v = json_obj_get(obj, key);
    return (v && v->type == JSON_NUM) ? v->u.num : def;
}

bool json_get_bool(const JsonVal *obj, const char *key, bool def) {
    const JsonVal *v = json_obj_get(obj, key);
    return (v && v->type == JSON_BOOL) ? v->u.b : def;
}

bool json_get_addr(const JsonVal *obj, const char *key, uint64_t *out) {
    const JsonVal *v = json_obj_get(obj, key);
    if (!v || !out) return false;
    if (v->type == JSON_NUM) {
        if (v->u.num < 0.0) return false;
        *out = (uint64_t)v->u.num;
        return true;
    }
    if (v->type == JSON_STR && v->u.str.s && v->u.str.s[0]) {
        const char *s = v->u.str.s;
        char *end = NULL;
        unsigned long long u;
        while (isspace((unsigned char)*s)) s++;
        if (!*s) return false;
        if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) u = strtoull(s, &end, 16);
        else u = strtoull(s, &end, 10);
        if (!end || end == s) return false;
        while (isspace((unsigned char)*end)) end++;
        if (*end != '\0') return false;
        *out = (uint64_t)u;
        return true;
    }
    return false;
}

/* ---------------- builder ---------------- */
void jb_init(JsonBuf *jb) {
    memset(jb, 0, sizeof *jb);
    jb->cap = 512;
    jb->data = (char *)malloc(jb->cap);
    if (jb->data) jb->data[0] = '\0';
    else { jb->cap = 0; jb->oom = true; }
}

void jb_free(JsonBuf *jb) {
    if (!jb) return;
    free(jb->data);
    memset(jb, 0, sizeof *jb);
}

const char *jb_str_data(const JsonBuf *jb) {
    return (jb && jb->data) ? jb->data : "";
}

static void jb_ensure(JsonBuf *jb, size_t extra) {
    size_t need, nc;
    char *nd;
    if (jb->oom) return;
    if (extra > SIZE_MAX - jb->len - 1) { jb->oom = true; return; }
    need = jb->len + extra + 1;
    if (need <= jb->cap) return;
    nc = jb->cap ? jb->cap * 2 : 512;
    while (nc < need) {
        if (nc > SIZE_MAX / 2) { nc = need; break; }
        nc *= 2;
    }
    nd = (char *)realloc(jb->data, nc);
    if (!nd) { jb->oom = true; return; }
    jb->data = nd;
    jb->cap = nc;
}

static void jb_putn(JsonBuf *jb, const char *s, size_t n) {
    jb_ensure(jb, n);
    if (jb->oom) return;
    memcpy(jb->data + jb->len, s, n);
    jb->len += n;
    jb->data[jb->len] = '\0';
}

static void jb_putc(JsonBuf *jb, char c) {
    jb_ensure(jb, 1);
    if (jb->oom) return;
    jb->data[jb->len++] = c;
    jb->data[jb->len] = '\0';
}

static void jb_comma(JsonBuf *jb) {
    if (jb->depth > 0 && jb->depth <= 64) {
        if (jb->need_comma[jb->depth - 1]) jb_putc(jb, ',');
        jb->need_comma[jb->depth - 1] = true;
    }
}

void jb_obj_open(JsonBuf *jb) {
    jb_comma(jb);
    jb_putc(jb, '{');
    if (jb->depth < 64) jb->need_comma[jb->depth] = false;
    jb->depth++;
}

void jb_obj_close(JsonBuf *jb) {
    if (jb->depth > 0) jb->depth--;
    jb_putc(jb, '}');
}

void jb_arr_open(JsonBuf *jb) {
    jb_comma(jb);
    jb_putc(jb, '[');
    if (jb->depth < 64) jb->need_comma[jb->depth] = false;
    jb->depth++;
}

void jb_arr_close(JsonBuf *jb) {
    if (jb->depth > 0) jb->depth--;
    jb_putc(jb, ']');
}

static void jb_write_escaped(JsonBuf *jb, const char *s, size_t n) {
    size_t i;
    jb_putc(jb, '"');
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
        case '"':  jb_putn(jb, "\\\"", 2); break;
        case '\\': jb_putn(jb, "\\\\", 2); break;
        case '\b': jb_putn(jb, "\\b", 2); break;
        case '\f': jb_putn(jb, "\\f", 2); break;
        case '\n': jb_putn(jb, "\\n", 2); break;
        case '\r': jb_putn(jb, "\\r", 2); break;
        case '\t': jb_putn(jb, "\\t", 2); break;
        default:
            if (c < 0x20u) {
                char esc[8];
                snprintf(esc, sizeof esc, "\\u%04x", (unsigned)c);
                jb_putn(jb, esc, 6);
            } else {
                jb_putc(jb, (char)c);
            }
            break;
        }
    }
    jb_putc(jb, '"');
}

void jb_key(JsonBuf *jb, const char *key) {
    jb_comma(jb);
    if (!key) key = "";
    jb_write_escaped(jb, key, strlen(key));
    jb_putc(jb, ':');
    /* the upcoming value belongs to this key, so suppress comma before it */
    if (jb->depth > 0 && jb->depth <= 64) jb->need_comma[jb->depth - 1] = false;
}

void jb_strn(JsonBuf *jb, const char *s, size_t n) {
    jb_comma(jb);
    if (!s) { s = ""; n = 0; }
    jb_write_escaped(jb, s, n);
}

void jb_str(JsonBuf *jb, const char *s) {
    if (!s) s = "";
    jb_strn(jb, s, strlen(s));
}

void jb_i64(JsonBuf *jb, int64_t v) {
    char tmp[32];
    int n;
    jb_comma(jb);
    n = snprintf(tmp, sizeof tmp, "%lld", (long long)v);
    if (n > 0) jb_putn(jb, tmp, (size_t)n);
}

void jb_u64(JsonBuf *jb, uint64_t v) {
    char tmp[32];
    int n;
    jb_comma(jb);
    n = snprintf(tmp, sizeof tmp, "%llu", (unsigned long long)v);
    if (n > 0) jb_putn(jb, tmp, (size_t)n);
}

void jb_hex64(JsonBuf *jb, uint64_t v) {
    char tmp[32];
    snprintf(tmp, sizeof tmp, "0x%llx", (unsigned long long)v);
    jb_str(jb, tmp);
}

void jb_dbl(JsonBuf *jb, double v) {
    char tmp[48];
    int n;
    jb_comma(jb);
    if (isnan(v) || isinf(v)) { jb_putn(jb, "null", 4); return; }
    n = snprintf(tmp, sizeof tmp, "%.6g", v);
    if (n > 0) jb_putn(jb, tmp, (size_t)n);
}

void jb_bool(JsonBuf *jb, bool v) {
    jb_comma(jb);
    if (v) jb_putn(jb, "true", 4);
    else jb_putn(jb, "false", 5);
}

void jb_null(JsonBuf *jb) {
    jb_comma(jb);
    jb_putn(jb, "null", 4);
}

void jb_raw(JsonBuf *jb, const char *raw_json) {
    jb_comma(jb);
    if (!raw_json) raw_json = "null";
    jb_putn(jb, raw_json, strlen(raw_json));
}

void jb_kv_str(JsonBuf *jb, const char *key, const char *val) { jb_key(jb, key); jb_str(jb, val); }
void jb_kv_i64(JsonBuf *jb, const char *key, int64_t val) { jb_key(jb, key); jb_i64(jb, val); }
void jb_kv_u64(JsonBuf *jb, const char *key, uint64_t val) { jb_key(jb, key); jb_u64(jb, val); }
void jb_kv_hex64(JsonBuf *jb, const char *key, uint64_t val) { jb_key(jb, key); jb_hex64(jb, val); }
void jb_kv_dbl(JsonBuf *jb, const char *key, double val) { jb_key(jb, key); jb_dbl(jb, val); }
void jb_kv_bool(JsonBuf *jb, const char *key, bool val) { jb_key(jb, key); jb_bool(jb, val); }
void jb_kv_null(JsonBuf *jb, const char *key) { jb_key(jb, key); jb_null(jb); }

void jb_val(JsonBuf *jb, const JsonVal *v) {
    int i;
    if (!v) { jb_null(jb); return; }
    switch (v->type) {
    case JSON_NULL: jb_null(jb); break;
    case JSON_BOOL: jb_bool(jb, v->u.b); break;
    case JSON_NUM: {
        double d = v->u.num;
        if (d >= -9007199254740992.0 && d <= 9007199254740992.0 && floor(d) == d)
            jb_i64(jb, (int64_t)d);
        else
            jb_dbl(jb, d);
        break;
    }
    case JSON_STR: jb_strn(jb, v->u.str.s, v->u.str.len); break;
    case JSON_ARR:
        jb_arr_open(jb);
        for (i = 0; i < v->u.arr.count; i++) jb_val(jb, v->u.arr.items[i]);
        jb_arr_close(jb);
        break;
    case JSON_OBJ:
        jb_obj_open(jb);
        for (i = 0; i < v->u.obj.count; i++) {
            jb_key(jb, v->u.obj.pairs[i].key);
            jb_val(jb, v->u.obj.pairs[i].val);
        }
        jb_obj_close(jb);
        break;
    }
}
