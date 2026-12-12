/* scalpel_disasm.h - x86-64 (subset, length-accurate) + ARM64 (subset)
   disassembler. First-party C99. Intel-syntax output. Unknown or
   truncated encodings fall back to a single-byte `db` (x86) or `.word`
   (ARM64) so linear sweeps always make progress. */
#ifndef SCALPEL_DISASM_H
#define SCALPEL_DISASM_H

#include "scalpel_binary.h"

typedef struct {
    int      len;        /* instruction length in bytes (>= 1) */
    bool     valid;      /* fully decoded mnemonic vs db/.word fallback */
    bool     is_branch;  /* jmp / jcc / call / ret-family control flow */
    bool     is_call;
    bool     has_target;
    uint64_t target;     /* absolute VA of branch/call target */
    bool     has_ref;    /* references a data address (not a branch) */
    uint64_t ref;        /* absolute VA of the referenced data */
    char     mnemonic[24];
    char     operands[96];
    char     text[112];  /* "mnemonic operands" */
} Insn;

/* Core decoder over a raw buffer. `arch` picks the ISA; UNKNOWN and
   32-bit x86 fall through to the x86-64 decoder (32-bit encodings are
   a subset; REX bytes then read as inc/dec, acceptable for v1). */
int disasm_at_arch(const uint8_t *data, size_t len, size_t off, uint64_t va,
                   BinArch arch, Insn *out);
/* Convenience wrapper using the BinaryFile's own architecture. */
int disasm_at(const BinaryFile *b, size_t off, uint64_t va, Insn *out);
/* Same, but derives VA from the file offset via section mapping. */
int disasm_at_off(const BinaryFile *b, size_t off, Insn *out);

#endif
