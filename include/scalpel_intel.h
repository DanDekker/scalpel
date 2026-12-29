/* scalpel_intel.h - Reverse-engineering intelligence layer:
     * Function profile & capability tagging (cyclomatic complexity, loops,
       stack frame, callers/callees, strings, API hashes, risk score)
     * Structured C-like pseudocode decompiler lifter (x86-64 + ARM64)
     * Binary security triage & priority target ranking
     * N-hop call graph extraction
   First-party C99, completely headless (no SDL). */
#ifndef SCALPEL_INTEL_H
#define SCALPEL_INTEL_H

#include "scalpel_binary.h"
#include "scalpel_analysis.h"
#include "scalpel_deobf.h"

/* Optional resolver callbacks so custom renames, prototypes, and inline
   comments from CollabHub appear inside pseudocode, triage, and call graphs. */
typedef struct {
    const BinaryFile   *bin;
    const BinFunction  *funcs;    int nfuncs;
    const BinString    *strings;  int nstrings;
    const XrefEdge     *edges;    int nedges;
    const DeobfResults *deobf;    bool deobf_ran;
    const EntropyInfo  *entropy;
    void *user_ctx;
    bool (*resolve_name)(void *ctx, uint64_t va, char *out, size_t cap);
    bool (*resolve_comment)(void *ctx, uint64_t va, char *out, size_t cap);
    bool (*resolve_proto)(void *ctx, uint64_t va, char *out, size_t cap);
} IntelCtx;

/* Capability bitflags inferred from calls, imports, strings, and instructions. */
#define CAP_CRYPTO      (1u << 0)
#define CAP_ANTIDEBUG   (1u << 1)
#define CAP_NETWORK     (1u << 2)
#define CAP_FILEIO      (1u << 3)
#define CAP_PROCESS     (1u << 4)
#define CAP_MEMORY      (1u << 5)
#define CAP_EXEC        (1u << 6)
#define CAP_FLATTENED   (1u << 7)
#define CAP_OBFUSCATED  (1u << 8)
#define CAP_COMPLEX     (1u << 9)
#define CAP_STRINGS     (1u << 10)
#define CAP_PERSIST     (1u << 11)
#define CAP_INJECT      (1u << 12)
#define CAP_PRIVILEGE   (1u << 13)
#define CAP_SYNC        (1u << 14)
#define CAP_VULN_SINK   (1u << 15)

#define INTEL_MAX_REFS 64
typedef struct {
    uint64_t addr;
    size_t   off;
    uint64_t size;
    char     name[96];
    char     proto[160];
    int      nblocks;
    int      nedges;
    int      complexity;     /* cyclomatic complexity: E - N + 2 */
    int      nloops;         /* back-edges in CFG */
    int      ninsns;
    int      stack_frame;    /* inferred bytes reserved on stack */
    int      inferred_args;  /* inferred register argument count (0..6) */
    uint64_t callers[INTEL_MAX_REFS];
    int      ncallers;
    uint64_t callees[INTEL_MAX_REFS];
    int      ncallees;
    int      str_idx[INTEL_MAX_REFS]; /* indices into ctx->strings */
    int      nstrs;
    int      n_deobf_strs;
    int      n_api_hashes;
    int      n_junk;
    int      n_opaque;
    int      n_antidebug;
    bool     is_flattened;
    uint32_t caps;           /* CAP_* bitmask */
    int      risk_score;     /* 0..100 priority/suspiciousness score */
} FuncIntel;

typedef struct {
    uint64_t addr;
    char     name[96];
    int      risk_score;
    int      complexity;
    int      ncallers;
    int      ncallees;
    uint32_t caps;
} TriageTarget;

#define TRIAGE_MAX_TARGETS 16
#define TRIAGE_MAX_SUSP    32
typedef struct {
    bool     has_nx;         /* no RWX sections */
    bool     has_pie;        /* PIE / dynamic / Mach-O ASLR hint */
    bool     has_canary;     /* stack protector (__stack_chk_fail) */
    bool     has_relro;      /* ELF PT_GNU_RELRO */
    bool     has_full_relro; /* ELF BIND_NOW / DF_BIND_NOW */
    bool     has_fortify;    /* __*_chk fortified libc imports */
    bool     has_cet;        /* endbr64 / Intel CET hints */
    bool     has_cfg;        /* PE Control Flow Guard (GUARD_CF) */
    bool     elf_exec_stack; /* ELF PT_GNU_STACK with PF_X */
    bool     entry_anomaly;  /* entry point outside executable section */
    int      init_count;     /* constructor / TLS callback count */
    uint32_t pe_timestamp;   /* PE COFF TimeDateStamp (0 if non-PE) */
    uint16_t pe_dll_chars;   /* PE Optional Header DllCharacteristics */
    uint64_t overlay_off;    /* trailing bytes offset past last section */
    uint64_t overlay_size;   /* trailing overlay length (0 = none) */
    double   overlay_entropy;/* Shannon entropy of overlay bytes */
    char     compiler_hint[64];/* ELF .comment compiler/toolchain hint */
    char     import_hash[65];  /* SHA-256 of sorted lowercase imported names */
    char     packer_hint[64];/* suspicious section/packer signature */
    bool     is_stripped;    /* no defined FUNC symbols */
    bool     is_signed;      /* codesig_size > 0 */
    bool     likely_packed;  /* max entropy > 7.2 or high-entropy exec section */
    int      rwx_sections;
    int      high_entropy_sections;
    double   avg_entropy;
    double   max_entropy;
    int      total_funcs;
    int      total_strings;
    int      total_xref_edges;
    int      deobf_strings;
    int      deobf_flattened;
    int      deobf_hashes_resolved;
    int      deobf_antidebug;
    int      deobf_junk;
    int      deobf_opaque;
    char     suspicious_apis[TRIAGE_MAX_SUSP][96];
    int      nsusp_apis;
    TriageTarget top_targets[TRIAGE_MAX_TARGETS];
    int          ntop_targets;
    int          overall_risk; /* 0..100 */
    char         verdict[128];
} BinaryTriage;

typedef struct {
    uint64_t from_va;
    uint64_t to_va;
    int      depth;
} CallGraphEdge;

typedef struct {
    uint32_t    value;
    size_t      off;
    uint64_t    va;
    uint64_t    func_va;     /* enclosing function VA (0 if in data) */
    bool        in_code;
    const char *name;
    const char *category;    /* crypto, hash, vm, protocol, debug */
} MagicConstHit;

typedef struct {
    uint64_t data_va;
    uint64_t ref_va;
    uint64_t func_va;
    int      depth;
} DataXrefHop;

/* Lookup a 32-bit value against known crypto/hash/VM/magic constants.
   Returns human-readable label (or NULL). Populates *out_cat if non-NULL. */
const char *intel_lookup_magic_const(uint32_t val, const char **out_cat);

/* Scan binary data (LE+BE) and disassembled immediates for known magic
   constants. Returns hit count written to `out` (up to `max_out`). */
int intel_scan_magic_constants(const IntelCtx *ctx, MagicConstHit *out, int max_out);

/* Trace recursive data xrefs from `data_va` -> referencing functions -> callers
   up to `max_depth` (clamped 1..5). Returns hop count written to `out`. */
int intel_trace_data_xrefs(const IntelCtx *ctx, uint64_t data_va, uint64_t span,
                           int max_depth, DataXrefHop *out, int max_out);

/* Analyze a single function into `out`. Returns false on invalid input. */
bool intel_analyze_func(const IntelCtx *ctx, const BinFunction *fn, FuncIntel *out);

/* Produce structured C-like pseudocode for `fn` into `out` (NUL-terminated).
   Returns bytes written (excluding NUL), or 0 on error. */
size_t intel_decompile_func(const IntelCtx *ctx, const BinFunction *fn,
                            char *out, size_t cap);

/* Automated binary triage & security posture assessment. */
bool intel_triage(const IntelCtx *ctx, BinaryTriage *out);

/* Extract N-hop call graph around `root_va` (both outgoing callees and
   incoming callers up to `max_depth`, capped at `max_edges`). Returns
   edge count written to `out`. */
int intel_call_graph(const IntelCtx *ctx, uint64_t root_va, int max_depth,
                     bool include_callers, CallGraphEdge *out, int max_edges);

/* Format capability bitmask into comma-separated tags (e.g. "crypto,anti-debug"). */
void intel_format_caps(uint32_t caps, char *out, size_t cap);

/* Helper: resolve best display name for `va` (custom rename -> symbol -> func -> "sub_..."). */
void intel_resolve_name(const IntelCtx *ctx, uint64_t va, char *out, size_t cap);

/* Helper: find string containing or starting at `va` (returns index into ctx->strings, or -1). */
int intel_find_string_at(const IntelCtx *ctx, uint64_t va);

#endif
