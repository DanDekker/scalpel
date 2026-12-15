/* scalpel_json.h - first-party C99 JSON parser and growable builder.
   RFC 8259 compliant with strict depth limits for hostile input safety.
   Zero external dependencies beyond libc. */
#ifndef SCALPEL_JSON_H
#define SCALPEL_JSON_H

#include "app_types.h"
#include <stddef.h>
#include <stdint.h>

typedef enum {
    JSON_NULL = 0,
    JSON_BOOL,
    JSON_NUM,
    JSON_STR,
    JSON_ARR,
    JSON_OBJ
} JsonType;

typedef struct JsonVal JsonVal;
typedef struct {
    char    *key;
    JsonVal *val;
} JsonPair;

struct JsonVal {
    JsonType type;
    union {
        bool   b;
        double num;
        struct { char *s; size_t len; } str;
        struct { JsonVal **items; int count, cap; } arr;
        struct { JsonPair *pairs; int count, cap; } obj;
    } u;
};

/* Parse a JSON value from `src` (length `len`). Returns NULL on syntax
   error, trailing garbage, depth overflow, or OOM. Caller frees with
   json_free(). */
JsonVal *json_parse(const char *src, size_t len, char *err, size_t err_cap);
void     json_free(JsonVal *v);

/* Typed object field accessors (NULL-safe). */
const JsonVal *json_obj_get(const JsonVal *obj, const char *key);
const char    *json_get_str(const JsonVal *obj, const char *key, const char *def);
int64_t        json_get_i64(const JsonVal *obj, const char *key, int64_t def);
uint64_t       json_get_u64(const JsonVal *obj, const char *key, uint64_t def);
double         json_get_num(const JsonVal *obj, const char *key, double def);
bool           json_get_bool(const JsonVal *obj, const char *key, bool def);
/* Parse an address/offset field that may be a JSON number OR a string
   ("0x401000" / "4198400"). Returns true when present and parsed. */
bool           json_get_addr(const JsonVal *obj, const char *key, uint64_t *out);

/* Growable JSON string builder. */
typedef struct {
    char  *data;
    size_t len;
    size_t cap;
    bool   oom;
    int    depth;
    bool   need_comma[64];
} JsonBuf;

void        jb_init(JsonBuf *jb);
void        jb_free(JsonBuf *jb);
const char *jb_str_data(const JsonBuf *jb);

void jb_obj_open(JsonBuf *jb);
void jb_obj_close(JsonBuf *jb);
void jb_arr_open(JsonBuf *jb);
void jb_arr_close(JsonBuf *jb);
void jb_key(JsonBuf *jb, const char *key);
void jb_str(JsonBuf *jb, const char *s);
void jb_strn(JsonBuf *jb, const char *s, size_t n);
void jb_i64(JsonBuf *jb, int64_t v);
void jb_u64(JsonBuf *jb, uint64_t v);
void jb_hex64(JsonBuf *jb, uint64_t v); /* emits "0x..." string */
void jb_dbl(JsonBuf *jb, double v);
void jb_bool(JsonBuf *jb, bool v);
void jb_null(JsonBuf *jb);
void jb_raw(JsonBuf *jb, const char *raw_json);

/* Convenience key+value emitters inside objects. */
void jb_kv_str(JsonBuf *jb, const char *key, const char *val);
void jb_kv_i64(JsonBuf *jb, const char *key, int64_t val);
void jb_kv_u64(JsonBuf *jb, const char *key, uint64_t val);
void jb_kv_hex64(JsonBuf *jb, const char *key, uint64_t val);
void jb_kv_dbl(JsonBuf *jb, const char *key, double val);
void jb_kv_bool(JsonBuf *jb, const char *key, bool val);
void jb_kv_null(JsonBuf *jb, const char *key);

/* Serialize a parsed JsonVal back to JSON (for echoing IDs, etc.). */
void jb_val(JsonBuf *jb, const JsonVal *v);

#endif
