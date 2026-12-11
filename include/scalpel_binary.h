/* scalpel_binary.h - binary file model: load + parse ELF / PE / Mach-O.
   First-party C99, no dependencies beyond libc. All parsing is bounds-
   checked: truncated or hostile files degrade to partial/RAW results
   instead of reading out of bounds. */
#ifndef SCALPEL_BINARY_H
#define SCALPEL_BINARY_H

#include "app_types.h"

typedef enum {
    BIN_UNKNOWN = 0, BIN_RAW, BIN_ELF32, BIN_ELF64,
    BIN_PE32, BIN_PE64, BIN_MACHO32, BIN_MACHO64, BIN_FAT, BIN_COFF
} BinFormat;

typedef enum { ARCH_UNKNOWN = 0, ARCH_X86_64, ARCH_X86, ARCH_ARM64, ARCH_ARM } BinArch;

#define BIN_SEC_EXEC  1u
#define BIN_SEC_WRITE 2u
#define BIN_SEC_READ  4u
#define BIN_SEC_ALLOC 8u /* mapped at runtime (ELF SHF_ALLOC; always set for PE/Mach-O/RAW) */

typedef struct {
    char     name[48];
    uint64_t file_off;
    uint64_t file_size;   /* bytes present in the file */
    uint64_t vaddr;       /* absolute VA (image base applied for PE) */
    uint64_t mem_size;    /* in-memory size (may exceed file_size: .bss) */
    uint32_t flags;       /* BIN_SEC_* */
} BinSection;

typedef struct {
    char     name[96];
    uint64_t addr;        /* absolute VA, 0 if undefined */
    uint64_t size;
    int      type;        /* 0 NOTYPE, 1 OBJECT, 2 FUNC, other = raw */
    bool     defined;
} BinSymbol;

typedef struct {
    uint8_t  *data;       /* owned copy of the whole file (mutable: patched) */
    size_t    len;
    char      path[512];  /* source path, "" for in-memory binaries */
    BinFormat format;
    BinArch   arch;
    bool      is64;
    bool      little_endian;
    uint64_t  image_base;
    uint64_t  entry;      /* absolute VA of entry point, 0 if unknown */
    BinSection *secs; int nsec, sec_cap;
    BinSymbol  *syms; int nsym, sym_cap;
    uint64_t  *pdata; int npdata; /* (begin,end) VA pairs from PE .pdata */
    uint64_t  *fstarts; int nfstarts; /* linker function-start VAs (Mach-O LC_FUNCTION_STARTS, ELF .eh_frame_hdr) */
    char      load_error[128]; /* last warning (format quirks), "" if clean */
    char      pdb_path[256];   /* CodeView PDB path (PE debug directory) */
    char      build_id[65];    /* hex build identifier: ELF GNU build-id / Mach-O LC_UUID */
    char      debuglink[256];  /* separate debug-file name (ELF .gnu_debuglink) */
    char      debugaltlink[256]; /* alternate debug-file name (ELF .gnu_debugaltlink) */
    char      libs[1024];      /* '; '-joined load-command library names (Mach-O) */
    char      rpath[1024];     /* '; '-joined rpath entries (Mach-O LC_RPATH / ELF DT_RUNPATH) */
    char      soname[256];     /* library identity name (Mach-O LC_ID_DYLIB / ELF DT_SONAME) */
    char      slices[128];     /* '; '-joined fat slice arch names (Mach-O universal) */
    char      target[64];      /* Mach-O target "platform minos (SDK x)" (LC_BUILD_VERSION) */
    uint64_t  codesig_off, codesig_size; /* LC_CODE_SIGNATURE file range, 0 if unsigned */
} BinaryFile;

/* Load a file from disk and parse it. Returns false only on I/O failure
   (missing file, empty, out of memory); unknown formats load as RAW. */
bool binary_load(BinaryFile *b, const char *path);
/* Parse an in-memory buffer (copied; caller keeps ownership of `data`). */
bool binary_parse(BinaryFile *b, const uint8_t *data, size_t len);
void binary_free(BinaryFile *b);

/* Write the (possibly patched) image back to b->path, or to `alt_path`
   when non-NULL. Returns false on I/O error. */
bool binary_save(const BinaryFile *b, const char *alt_path);

/* VA <-> file offset translation through sections/segments. */
bool binary_va_to_off(const BinaryFile *b, uint64_t va, size_t *out_off);
bool binary_off_to_va(const BinaryFile *b, size_t off, uint64_t *out_va);
const BinSection *binary_section_at_off(const BinaryFile *b, size_t off);
const BinSection *binary_section_at_va(const BinaryFile *b, uint64_t va);
const BinSymbol  *binary_symbol_at(const BinaryFile *b, uint64_t va); /* defined, exact or containing */

const char *binary_format_name(BinFormat f);
const char *binary_arch_name(BinArch a);

/* Synthetic x86-64 ELF64 used as the no-file demo (and in tests).
   On success *out is malloc'd; caller frees. */
bool binary_make_demo(uint8_t **out, size_t *out_len);

#endif
