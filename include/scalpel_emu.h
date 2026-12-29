/* scalpel_emu.h - Sandboxed first-party x86-64 & ARM64 dynamic micro-emulator.
   Safely executes binary functions in an isolated virtual CPU + copy-on-write
   virtual RAM (zero host OS execution!) to capture:
     - Dynamically constructed stack strings & XOR/custom decrypted buffers
     - Live API & syscall call traces with concrete register/string arguments
     - Indirect call/branch targets resolved only at runtime
     - Self-modifying code writes and runtime anti-debug checks
   Strict C99, headless (no SDL). */
#ifndef SCALPEL_EMU_H
#define SCALPEL_EMU_H

#include "scalpel_binary.h"
#include "scalpel_disasm.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define EMU_MAX_CALLS      48
#define EMU_MAX_BUFS       24
#define EMU_MAX_INDIRECTS  24
#define EMU_MAX_PATCHES    256
#define EMU_STACK_BASE     0x7fff0000ULL
#define EMU_STACK_SIZE     0x8000U
#define EMU_HEAP_BASE      0x60000000ULL
#define EMU_HEAP_SIZE      0x4000U

typedef struct {
    uint64_t va;
    uint8_t  orig;
    uint8_t  val;
} EmuPatch;

typedef struct {
    uint64_t call_va;
    uint64_t target_va;
    char     target_name[96];
    uint64_t args[4];
    char     arg_str[96];   /* dereferenced string from arg0/arg1 if readable */
    uint64_t ret_val;
    bool     is_syscall;
} EmuCallEvent;

typedef struct {
    uint64_t va;
    int      len;
    bool     is_string;     /* true = printable runtime string, false = binary/key buffer */
    bool     in_code_or_data; /* true = modified image memory (runtime unpack/decrypt) */
    char     preview[128];
} EmuDecodedBuf;

typedef struct {
    uint64_t from_va;
    uint64_t to_va;
    bool     is_call;
} EmuIndirectEdge;

typedef struct {
    uint64_t        start_va;
    uint64_t        final_pc;
    uint64_t        ret_val;
    int             steps_executed;
    int             unique_pcs;
    bool            hit_syscall;
    bool            hit_antidebug;
    bool            self_modified;
    char            stop_reason[96];

    EmuCallEvent    calls[EMU_MAX_CALLS];
    int             ncalls;
    EmuDecodedBuf   bufs[EMU_MAX_BUFS];
    int             nbufs;
    EmuIndirectEdge indirects[EMU_MAX_INDIRECTS];
    int             nindirects;
    EmuPatch        patches[EMU_MAX_PATCHES]; /* sorted image-memory diffs (VA, orig, val) */
    int             npatches;
} EmuTrace;

/* Optional symbol resolver callback so emulated calls resolve custom renames too. */
typedef bool (*EmuResolveFn)(void *ctx, uint64_t va, char *out, size_t cap);

/* Emulate starting at `start_va` for at most `max_steps` instructions (clamped to 1..2048).
   `initial_args` (optional, may be NULL) seeds first 4 ABI argument registers.
   Completely isolated: never writes to `bin->data` or host OS. */
bool emu_run(const BinaryFile *bin, uint64_t start_va, int max_steps,
             const uint64_t *initial_args,
             EmuResolveFn resolve_fn, void *resolve_ctx,
             EmuTrace *out);

/* Extended emulation allowing an optional pre-seeded buffer placed on the virtual
   heap (e.g. a concrete password/input passed via arg0). If `seed_buf` is non-NULL
   and `seed_len > 0`, allocates it on virtual heap and returns its VA in `*out_seed_va`. */
bool emu_run_ex(const BinaryFile *bin, uint64_t start_va, int max_steps,
                const uint64_t *initial_args,
                const uint8_t *seed_buf, size_t seed_len,
                uint64_t *out_seed_va,
                EmuResolveFn resolve_fn, void *resolve_ctx,
                EmuTrace *out);

#endif
