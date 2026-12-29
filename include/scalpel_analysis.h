/* scalpel_analysis.h - strings, entropy, function discovery, xrefs,
   byte/text search, and a linear-sweep instruction index.
   First-party C99; all outputs are malloc'd and caller-freed. */
#ifndef SCALPEL_ANALYSIS_H
#define SCALPEL_ANALYSIS_H

#include "scalpel_binary.h"
#include "scalpel_disasm.h"

#define BIN_STR_ASCII   0 /* plain byte string */
#define BIN_STR_UTF16LE 1 /* UTF-16LE wide string; text holds the decoded narrow form */

typedef struct {
    size_t   off;
    uint64_t va;
    int      len;        /* full run length in file bytes (UTF-16LE: 2 per char) */
    char     text[96];   /* printable run, truncated to fit */
    int      enc;        /* BIN_STR_ASCII or BIN_STR_UTF16LE */
} BinString;

typedef struct {
    uint64_t addr;       /* absolute VA */
    size_t   off;        /* file offset */
    uint64_t size;       /* bytes until next function / section end (0 = unknown) */
    char     name[96];
    int      source;     /* 0 symbol, 1 call target, 2 entry, 3 prologue scan, 4 PE .pdata, 5 linker function starts */
} BinFunction;

typedef struct { uint64_t target; int count; } Xref;

typedef enum {
    XREF_CALL = 0,
    XREF_JMP  = 1,
    XREF_JCC  = 2,
    XREF_DATA = 3
} XrefKind;

typedef struct {
    uint64_t from_va;
    size_t   from_off;
    uint64_t to_va;
    int      kind; /* XrefKind */
} XrefEdge;

typedef struct { size_t off; uint64_t va; } InsnIdx; /* one decoded instruction start */

typedef struct {
    double *blocks;      /* per-256-byte Shannon entropy, malloc'd */
    int     nblocks;
    double  avg, max;
} EntropyInfo;

double shannon_entropy(const uint8_t *data, size_t len);

bool analysis_strings(const BinaryFile *b, BinString **out, int *count);
void analysis_free_strings(BinString *s);

void analysis_entropy(const BinaryFile *b, EntropyInfo *e);
void analysis_free_entropy(EntropyInfo *e);

/* Discovered functions sorted by address. Returns count (>=0) or -1 on
   OOM. *out is malloc'd (free() it). */
int analysis_functions(const BinaryFile *b, BinFunction **out);
/* Xrefs sorted by target for binary search. Caller frees. */
Xref *analysis_xrefs(const BinaryFile *b, int *count);
int analysis_xref_count_for(const Xref *xrefs, int n, uint64_t target);
/* Data xrefs: non-branch references to data addresses, from
   Insn.has_ref (x86-64 RIP-relative operands; ARM64 ADR/ADRP and
   LDR-literal, which also carry has_target). Same sorted tally shape
   as analysis_xrefs; disjoint from it: branch targets never appear
   here and data targets never there. */
Xref *analysis_data_xrefs(const BinaryFile *b, int *count);
/* Total references whose target lies in [base, base+span): the string
   interior case — refs to string+N count toward the string. Uses the
   wrap-safe subtraction form (target-base < span); xrefs must be sorted
   (tally output). Span 0 yields 0. */
int analysis_xref_count_in(const Xref *xrefs, int n, uint64_t base, uint64_t span);
/* Directed cross-reference edges (both branch/call and data refs), sorted
   by (to_va, from_va). Caller frees. */
XrefEdge *analysis_xref_edges(const BinaryFile *b, int *count);
/* Copy incoming edges whose target falls in [base, base+span) (span=1 for
   exact VA match). Returns total matches (copies up to `max_out`). */
int analysis_xrefs_to(const XrefEdge *edges, int n, uint64_t base, uint64_t span,
                      XrefEdge *out, int max_out);
/* Copy outgoing edges whose from_va lies in [func_va, func_va+func_size).
   Returns total matches (copies up to `max_out`). */
int analysis_xrefs_from(const XrefEdge *edges, int n, uint64_t func_va, uint64_t func_size,
                        XrefEdge *out, int max_out);
/* Shortest call/tail-jump path from `start_va` (function VA or inside one) to
   `target_va` using BFS over XREF_CALL/XREF_JMP edges. Writes ordered function
   VAs [start_func, ..., target_func] into `out_path` (up to `max_hops`).
   Returns node count (>= 1 when found, 0 if unreachable or invalid). */
int analysis_find_call_path(const XrefEdge *edges, int nedges,
                            const BinFunction *funcs, int nfuncs,
                            uint64_t start_va, uint64_t target_va,
                            int max_depth, uint64_t *out_path, int max_hops);
/* Format a call path array as "fn1 -> fn2 -> fn3" using symbol/func names. */
void analysis_format_call_path(const BinFunction *funcs, int nfuncs,
                               const uint64_t *path, int npath,
                               char *out, size_t cap);
/* Linear-sweep instruction index over executable sections, sorted by
   file offset, capped at 262144 entries. Caller frees. */
InsnIdx *analysis_insn_index(const BinaryFile *b, int *count);
int analysis_insn_find(const InsnIdx *idx, int n, size_t off); /* last insn with start <= off, or -1 */

/* ---- control-flow graph (basic blocks of one function) ---- */
typedef enum { TERM_FALL = 0, TERM_JMP, TERM_JCC, TERM_RET } CfgTerm;
typedef enum { EDGE_FALL = 0, EDGE_BRANCH = 1, EDGE_CALL = 2 } CfgEdgeKind;
typedef struct {
    size_t   off;         /* file offset of first instruction */
    uint64_t va;
    size_t   bytes;       /* total bytes */
    int      ninsn;
    int      term;        /* CfgTerm */
    int      succ1;       /* branch/jump/call target block, or -1 */
    int      succ2;       /* fallthrough block (TERM_JCC), or -1 */
    int      edge1_kind;  /* CfgEdgeKind for succ1 */
    int      edge2_kind;  /* always EDGE_FALL for succ2 */
} CfgBlock;

/* Build basic blocks for [func_va, func_va+func_size). Blocks are
   sorted by VA; succ indices refer to positions in the returned array.
   Leaders: function entry, branch/call targets inside the function,
   and the instruction after any jmp/jcc/ret. Caller frees *out.
   Returns block count (>= 0) or -1 on bad input/OOM. */
int cfg_build(const BinaryFile *b, uint64_t func_va, uint64_t func_size, CfgBlock **out);
/* Block containing `va` (greatest start <= va within its byte span), or -1. */
int cfg_block_at(const CfgBlock *blocks, int n, uint64_t va);

/* Search: next match at or after `from`; with wrap, continues from 0.
   Returns SIZE_MAX when not found. Linear-time (KMP) scan. */
size_t analysis_find_bytes(const BinaryFile *b, const uint8_t *pat, size_t plen,
                           size_t from, bool wrap);
/* Greatest match start strictly before `before`, or SIZE_MAX. One pass. */
size_t analysis_find_bytes_before(const BinaryFile *b, const uint8_t *pat, size_t plen,
                                  size_t before);
size_t analysis_find_text(const BinaryFile *b, const char *needle,
                          size_t from, bool wrap);
/* Parse a masked hex pattern like "48 8b ?? 00 ?? e8" into `pat` and `mask`
   (mask[i]=0xFF for exact byte, 0x00 for wildcard '??'). Returns byte count
   (> 0) or 0 on syntax error. */
int analysis_parse_masked_hex(const char *s, uint8_t *pat, uint8_t *mask, int cap);
/* Find first masked byte match at or after `from` (wraps when `wrap`).
   Returns SIZE_MAX when not found. */
size_t analysis_find_masked(const BinaryFile *b, const uint8_t *pat, const uint8_t *mask,
                            size_t plen, size_t from, bool wrap);
/* Greatest masked match start strictly before `before`, or SIZE_MAX. */
size_t analysis_find_masked_before(const BinaryFile *b, const uint8_t *pat, const uint8_t *mask,
                                   size_t plen, size_t before);

#endif
