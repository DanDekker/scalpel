/* scalpel_deobf.h - deobfuscation analysis pass.
   Covers the practical obfuscation families:
     * stack strings (byte-at-a-time stores to [rsp/rbp+x] / ARM64 strb)
     * XOR decoder stubs (loop with xor [reg],key) - key + buffer recovered
     * single-byte XOR encoded strings (key-filtered run scan)
     * control-flow flattening (dispatcher + state recovery + dead blocks)
     * junk instructions, opaque predicates, substitution hints
     * API-name hashing (ROR13 / CRC32 / djb2 / FNV-1a) vs dictionary
     * anti-debug / VM indicators
   First-party C99, headless-testable. All outputs malloc'd. */
#ifndef SCALPEL_DEOBF_H
#define SCALPEL_DEOBF_H

#include "scalpel_binary.h"
#include "scalpel_analysis.h"
#include "scalpel_disasm.h"

typedef enum {
    DEOBF_STR_STUB = 0,
    DEOBF_STR_STACK = 1,
    DEOBF_STR_XORRUN = 2,
    DEOBF_STR_XOR_MULTI = 3,
    DEOBF_STR_ADD = 4
} DecodedKind;
typedef struct {
    size_t   off;         /* file offset of encoded bytes */
    uint64_t va;          /* VA of buffer (0 when runtime-relative, e.g. stack) */
    int      len;         /* encoded length */
    uint8_t  key;         /* XOR/ADD key (DEOBF_STR_STACK: unused) */
    int      kind;        /* DecodedKind */
    char     text[128];   /* decoded printable text */
} DecodedString;

typedef enum { ANN_JUNK = 0, ANN_OPAQUE = 1, ANN_ANTIDEBUG = 2, ANN_SUBST = 3 } AnnotKind;
typedef struct {
    size_t   off;
    uint64_t va;
    int      kind;        /* AnnotKind */
    char     note[96];
} DeobfAnnot;

typedef enum { HASH_ROR13 = 0, HASH_CRC32 = 1, HASH_DJB2 = 2, HASH_FNV1A = 3 } HashAlgo;
typedef struct {
    uint32_t     hash;
    size_t       off;     /* offset of the imm32 load / hash constant */
    int          algo;    /* HashAlgo */
    char         resolved[96]; /* dictionary hit, "" when unresolved */
} ApiHash;

typedef struct {
    uint64_t  func_addr;
    size_t    func_off;
    uint64_t  dispatcher_va;
    uint64_t *order;      /* recovered block VAs in execution order */
    int      *order_state;/* state value that selected each block */
    int       norder;
    uint64_t *dead;       /* unreachable (bogus) block VAs */
    int       ndead;
    int       nblocks;
} FlattenInfo;

typedef struct {
    DecodedString *strs;   int nstrs, str_cap;
    DeobfAnnot    *annots; int nannots, annot_cap;
    ApiHash       *hashes; int nhashes, hash_cap;
    FlattenInfo   *flats;  int nflats;
} DeobfResults;

/* Full deobfuscation pass. Returns false only on OOM/bad input. */
bool deobf_analyze(const BinaryFile *b, DeobfResults *out);
void deobf_free(DeobfResults *r);

/* Hash helpers (also used by tests as independent oracles via copies). */
uint32_t deobf_hash_ror13(const char *s);
uint32_t deobf_hash_crc32(const char *s);
uint32_t deobf_hash_djb2(const char *s);
uint32_t deobf_hash_fnv1a(const char *s);
/* Lookup a 32-bit hash against the built-in API dictionary.
   algo_hint: -1 tries all 4 algorithms, else HASH_ROR13..HASH_FNV1A.
   Returns true on match and populates *out_algo and out_name. */
bool deobf_resolve_hash(uint32_t hv, int algo_hint, int *out_algo, char *out_name, size_t cap);

/* First-party byte decoders (reused by swarm, MCP decode_data, and tests). */
size_t deobf_decode_base64(const char *src, size_t src_len, uint8_t *out, size_t out_cap);
size_t deobf_decode_hex(const char *src, size_t src_len, uint8_t *out, size_t out_cap);
size_t deobf_decode_url(const char *src, size_t src_len, uint8_t *out, size_t out_cap);
void   deobf_decode_xor(const uint8_t *src, size_t len, const uint8_t *key, size_t key_len, uint8_t *out);
void   deobf_decode_add(const uint8_t *src, size_t len, uint8_t delta, uint8_t *out);

#endif
