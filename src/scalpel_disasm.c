/* scalpel_disasm.c - x86-64 subset + ARM64 subset decoder.
   x86: length-accurate ModRM/SIB/displacement/immediate accounting for
   the common opcode maps; mnemonics formatted in Intel syntax. The
   goal is a trustworthy linear sweep for RE triage, not a full ISA:
   unimplemented encodings report `db` with a conservative length. */
#include "scalpel_disasm.h"
#include "scalpel_sysreg.h"
#include "scalpel_sveimm.h"
#include <stdio.h>
#include <string.h>

static void set_text(Insn *o) {
    if (o->operands[0]) snprintf(o->text, sizeof o->text, "%s %s", o->mnemonic, o->operands);
    else snprintf(o->text, sizeof o->text, "%s", o->mnemonic);
}
static const char *arm_sysreg_name(unsigned enc, int is_mrs) {
    size_t i;
    for (i = 0; i < sizeof ARM_SYSREG_NAMES / sizeof ARM_SYSREG_NAMES[0]; i++) {
        if (ARM_SYSREG_NAMES[i].enc == enc) return is_mrs ? ARM_SYSREG_NAMES[i].name_mrs : ARM_SYSREG_NAMES[i].name_msr;
        if (ARM_SYSREG_NAMES[i].enc > enc) break;
    }
    return NULL;
}
static void fallback_db(Insn *o, const uint8_t *d, size_t len, size_t off) {
    o->len = 1;
    o->valid = false;
    o->is_branch = false; o->is_call = false; o->has_target = false;
    snprintf(o->mnemonic, sizeof o->mnemonic, "db");
    snprintf(o->operands, sizeof o->operands, "0x%02x", (off < len) ? d[off] : 0);
    set_text(o);
}
static uint32_t rd_le(const uint8_t *d, size_t len, size_t off, int n) {
    uint32_t v = 0; int i;
    for (i = n - 1; i >= 0; i--) {
        if (off + (size_t)i < len) v = (v << 8) | d[off + (size_t)i];
        else v <<= 8;
    }
    return v;
}
static void fmt_hex(char *buf, size_t cap, uint64_t v) {
    snprintf(buf, cap, "0x%llx", (unsigned long long)v);
}
/* Scalar FP names end in ss or sd (converts to int contain ss2 or sd2). */
static bool mn_is_scalar(const char *m) {
    size_t n = strlen(m);
    if (!strncmp(m, "vpabs", 5) || !strncmp(m, "vpmins", 6) || !strncmp(m, "vpmaxs", 6) ||
        !strncmp(m, "vpdp", 4) || !strncmp(m, "vpcomp", 6) || !strncmp(m, "vp4", 3)) return false;
    if (n >= 2 && m[n - 1] == 's' && m[n - 2] == 's') return true;
    if (n >= 2 && m[n - 1] == 'd' && m[n - 2] == 's') return true;
    if (n >= 2 && m[n - 1] == 'h' && m[n - 2] == 's') return true; /* scalar half (sh) */
    return strstr(m, "ss2") != NULL || strstr(m, "sd2") != NULL;
}
static void fmt_simm(char *buf, size_t cap, int64_t v) {
    if (v < 0) snprintf(buf, cap, "-0x%llx", (unsigned long long)(0ull - (uint64_t)v)); /* INT64_MIN-safe */
    else snprintf(buf, cap, "0x%llx", (unsigned long long)v);
}
/* Format a multi-byte fallback as `db 0x.., 0x..` so undecoded (but
   length-accounted) instructions show what was consumed. */
static void db_bytes(Insn *o, const uint8_t *d, int L, size_t start) {
    int i;
    o->operands[0] = '\0';
    for (i = 0; i < L && i < 15; i++)
        snprintf(o->operands + strlen(o->operands), sizeof o->operands - strlen(o->operands),
                 "%s0x%02x", i ? ", " : "", d[start + (size_t)i]);
}

static const char *const R64[16] = {
    "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
    "r8","r9","r10","r11","r12","r13","r14","r15" };
static const char *const R32[16] = {
    "eax","ecx","edx","ebx","esp","ebp","esi","edi",
    "r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d" };
static const char *const R16[16] = {
    "ax","cx","dx","bx","sp","bp","si","di",
    "r8w","r9w","r10w","r11w","r12w","r13w","r14w","r15w" };
static const char *const R8[16] = {
    "al","cl","dl","bl","spl","bpl","sil","dil",
    "r8b","r9b","r10b","r11b","r12b","r13b","r14b","r15b" };
static const char *const R8HI[8] = { "al","cl","dl","bl","ah","ch","dh","bh" };
static const char *CCR[16] = {
    "o","no","b","ae","e","ne","be","a","s","ns","p","np","l","ge","le","g" };
static const char *const R64H[16] = {
    "r16","r17","r18","r19","r20","r21","r22","r23",
    "r24","r25","r26","r27","r28","r29","r30","r31" };
static const char *const R32H[16] = {
    "r16d","r17d","r18d","r19d","r20d","r21d","r22d","r23d",
    "r24d","r25d","r26d","r27d","r28d","r29d","r30d","r31d" };
static const char *gp_reg_name(int idx, int size, bool has_rex);
static const char *addr_reg_name(int idx, bool a67) {
    if (idx < 16) return a67 ? R32[idx] : R64[idx];
    return a67 ? R32H[idx - 16] : R64H[idx - 16];
}

static const char *reg_name(int idx, int size, bool has_rex) {
    if (size >= 8) return R64[idx & 15];
    if (size == 4) return R32[idx & 15];
    if (size == 2) return R16[idx & 15];
    if (!has_rex && idx >= 4 && idx < 8) return R8HI[idx];
    return R8[idx & 15];
}
static const char *gp_reg_name(int idx, int size, bool has_rex) {
    if (idx >= 16) return size >= 8 ? R64H[idx - 16] : size == 4 ? R32H[idx - 16] : reg_name(idx, size, has_rex);
    return reg_name(idx, size, has_rex);
}

/* Parse ModRM at d[pos]. Returns bytes consumed (modrm+sib+disp), or -1
   on truncation. Fills rm_text with the rm operand (register name when
   mod==3 and reg_size>0; memory bracket otherwise; for RIP-relative the
   bracket holds "[rip+disp]" and *rip_disp/has_rip describe it so the
   caller can append the resolved target once the full length is known).
   *reg_out gets the reg field with REX.R applied. */
static int parse_modrm_hi(const uint8_t *d, size_t len, size_t pos, int rex,
                          bool addr67, int reg_size, char *rm_text, size_t rm_cap,
                          int *reg_out, int64_t *rip_disp, bool *has_rip,
                          int b4, int x4, int dscale) {
    int modrm, mod, reg, rm;
    size_t p = pos + 1;
    char tmp[96];
    *has_rip = false; *rip_disp = 0;
    if (pos >= len) return -1;
    modrm = d[pos];
    mod = (modrm >> 6) & 3;
    reg = ((modrm >> 3) & 7) | ((rex & 4) ? 8 : 0); /* REX.R = bit 2 */
    rm = (modrm & 7) | ((rex & 1) ? 8 : 0) | (b4 ? 16 : 0);
    if (reg_out) *reg_out = reg;
    if (mod == 3) {
        snprintf(rm_text, rm_cap, "%s", gp_reg_name(rm, reg_size, rex != 0));
        return 1;
    }
    tmp[0] = '\0';
    /* memory operand (64-bit, or 32-bit with 0x67) */
    if (mod == 0 && (modrm & 7) == 5) { /* RIP/EIP-relative disp32 */
        int32_t disp;
        if (p + 4 > len) return -1;
        disp = (int32_t)rd_le(d, len, p, 4);
        if (!addr67) { *has_rip = true; *rip_disp = disp; }
        if (disp < 0) snprintf(tmp, sizeof tmp, "[%s-0x%llx]", addr67 ? "eip" : "rip", (unsigned long long)(-(int64_t)disp));
        else snprintf(tmp, sizeof tmp, "[%s+0x%llx]", addr67 ? "eip" : "rip", (unsigned long long)disp);
        snprintf(rm_text, rm_cap, "%s", tmp);
        return 5;
    }
    if ((modrm & 7) == 4) { /* SIB */
        int sib, scale, index, base;
        bool has_index, has_base, idx_printed = false;
        int32_t disp = 0;
        int ndisp = 0;
        if (p >= len) return -1;
        sib = d[p++];
        scale = 1 << ((sib >> 6) & 3);
        index = ((sib >> 3) & 7) | ((rex & 2) ? 8 : 0) | (x4 ? 16 : 0); /* REX.X = bit 1 */
        base = (sib & 7) | ((rex & 1) ? 8 : 0) | (b4 ? 16 : 0);          /* REX.B = bit 0 */
        has_index = ((sib >> 3) & 7) != 4 || (rex & 2) || x4;
        has_base = !(mod == 0 && (sib & 7) == 5 && !b4); /* EVEX bit4 makes base101 a real register */
        if (mod == 0 && (sib & 7) == 5 && !b4) ndisp = 4;
        else if (mod == 1) ndisp = 1;
        else if (mod == 2) ndisp = 4;
        if (p + (size_t)ndisp > len) return -1;
        if (ndisp == 1) disp = (int8_t)d[p] * (dscale > 0 ? dscale : 1);
        else if (ndisp == 4) disp = (int32_t)rd_le(d, len, p, 4);
        p += (size_t)ndisp;
        tmp[0] = '['; tmp[1] = '\0';
        if (has_base) snprintf(tmp + strlen(tmp), sizeof tmp - strlen(tmp), "%s", addr_reg_name(base, addr67));
        {
            /* SIB index field 100 (no X extension) is the riz/eiz pseudo-index;
               the reference decoder prints it when scale > 1, or when a base
               register other than rsp/r12 (base field 100) exists */
            bool riz = ((sib >> 3) & 7) == 4 && !(rex & 2) && !x4;
            if (has_index || (riz && (scale > 1 || (has_base && (sib & 7) != 4)))) {
                idx_printed = true;
                const char *sep = tmp[1] ? "+" : "";
                const char *iname = riz ? (addr67 ? "eiz" : "riz") : addr_reg_name(index, addr67);
                if (scale == 1 && has_base) snprintf(tmp + strlen(tmp), sizeof tmp - strlen(tmp), "%s%s", sep, iname);
                else snprintf(tmp + strlen(tmp), sizeof tmp - strlen(tmp), "%s%d*%s", sep, scale, iname);
            }
        }
        if (disp > 0) snprintf(tmp + strlen(tmp), sizeof tmp - strlen(tmp), "%s0x%lx", tmp[1] ? "+" : "", (unsigned long)disp);
        else if (disp < 0) snprintf(tmp + strlen(tmp), sizeof tmp - strlen(tmp), "-0x%lx", (unsigned long)(-(int64_t)disp));
        else if (!has_base && !idx_printed) snprintf(tmp + strlen(tmp), sizeof tmp - strlen(tmp), "0x0");
        snprintf(tmp + strlen(tmp), sizeof tmp - strlen(tmp), "]");
        snprintf(rm_text, rm_cap, "%s", tmp);
        return (int)(p - pos);
    }
    /* base register only, +/- disp */
    {
        int32_t disp = 0; int ndisp = (mod == 1) ? 1 : (mod == 2) ? 4 : 0;
        if (p + (size_t)ndisp > len) return -1;
        if (ndisp == 1) disp = (int8_t)d[p] * (dscale > 0 ? dscale : 1);
        else if (ndisp == 4) disp = (int32_t)rd_le(d, len, p, 4);
        p += (size_t)ndisp;
        snprintf(tmp, sizeof tmp, "[%s", addr_reg_name(rm | (b4 ? 16 : 0), addr67));
        if (disp > 0) snprintf(tmp + strlen(tmp), sizeof tmp - strlen(tmp), "+0x%lx", (unsigned long)disp);
        else if (disp < 0) snprintf(tmp + strlen(tmp), sizeof tmp - strlen(tmp), "-0x%lx", (unsigned long)(-(int64_t)disp));
        snprintf(tmp + strlen(tmp), sizeof tmp - strlen(tmp), "]");
        snprintf(rm_text, rm_cap, "%s", tmp);
        return (int)(p - pos);
    }
}

/* Last segment-override prefix byte seen by decode_x86 (0 = none).
   Only FS/GS are displayed; CS/SS/DS/ES have no effect in 64-bit mode. */
static int x86_seg;
static void seg_prefix_mem(char *rm, size_t cap) {
    size_t n;
    if (x86_seg != 0x64 && x86_seg != 0x65) return;
    if (rm[0] != '[') return;
    n = strlen(rm);
    if (n + 4 > cap) return;
    memmove(rm + 3, rm, n + 1);
    rm[0] = x86_seg == 0x64 ? 'f' : 'g';
    rm[1] = 's'; rm[2] = ':';
}
static int parse_modrm(const uint8_t *d, size_t len, size_t pos, int rex,
                       bool addr67, int reg_size, char *rm_text, size_t rm_cap,
                       int *reg_out, int64_t *rip_disp, bool *has_rip) {
    int r = parse_modrm_hi(d, len, pos, rex, addr67, reg_size, rm_text, rm_cap,
                           reg_out, rip_disp, has_rip, 0, 0, 0);
    if (r >= 0) seg_prefix_mem(rm_text, rm_cap);
    return r;
}

/* EVEX VSIB (gather/scatter) ModRM+SIB parser. The SIB index is a vector
   register of width class idx_ll (extension: synth X bit +8, ~P2.3 +16);
   the base is a GP register (extension: synth B bit +8, P0.3 +16).
   disp8 is scaled by dscale (the data element size). Returns bytes
   consumed from pos, or -1 on truncation / non-VSIB shape. */
static int parse_modrm_vsib(const uint8_t *d, size_t len, size_t pos, int rex,
                            bool addr67, uint8_t p0, uint8_t p2, int idx_ll, int dscale,
                            char *rm_text, size_t rm_cap, int *reg_out) {
    static const char *const VECP3[3] = { "xmm", "ymm", "zmm" };
    int modrm, mod, reg, sib, scale, idx5, base5;
    int32_t disp = 0; int ndisp = 0;
    bool has_base;
    size_t p = pos + 1;
    char tmp[128];
    if (pos >= len) return -1;
    modrm = d[pos];
    mod = (modrm >> 6) & 3;
    reg = ((modrm >> 3) & 7) | ((rex & 4) ? 8 : 0); /* EVEX.R = rex bit 2 */
    if (reg_out) *reg_out = reg;
    if (mod == 3 || (modrm & 7) != 4) return -1;
    if (p >= len) return -1;
    sib = d[p++];
    scale = 1 << ((sib >> 6) & 3);
    idx5 = ((sib >> 3) & 7) | ((rex & 2) ? 8 : 0) | (((p2 >> 3) & 1) ? 0 : 16);
    base5 = (sib & 7) | ((rex & 1) ? 8 : 0) | ((p0 & 8) ? 16 : 0);
    has_base = !(mod == 0 && (sib & 7) == 5 && !(p0 & 8));
    if (!has_base) ndisp = 4;
    else if (mod == 1) ndisp = 1;
    else if (mod == 2) ndisp = 4;
    if (p + (size_t)ndisp > len) return -1;
    if (ndisp == 1) disp = (int8_t)d[p] * dscale;
    else if (ndisp == 4) disp = (int32_t)rd_le(d, len, p, 4);
    p += (size_t)ndisp;
    tmp[0] = '['; tmp[1] = '\0';
    if (has_base) snprintf(tmp + strlen(tmp), sizeof tmp - strlen(tmp), "%s", addr_reg_name(base5, addr67));
    {
        const char *sep = tmp[1] ? "+" : "";
        if (scale == 1 && has_base)
            snprintf(tmp + strlen(tmp), sizeof tmp - strlen(tmp), "%s%s%d", sep, VECP3[idx_ll], idx5);
        else
            snprintf(tmp + strlen(tmp), sizeof tmp - strlen(tmp), "%s%d*%s%d", sep, scale, VECP3[idx_ll], idx5);
    }
    if (disp > 0) snprintf(tmp + strlen(tmp), sizeof tmp - strlen(tmp), "+0x%lx", (unsigned long)disp);
    else if (disp < 0) snprintf(tmp + strlen(tmp), sizeof tmp - strlen(tmp), "-0x%lx", (unsigned long)(-(int64_t)disp));
    snprintf(tmp + strlen(tmp), sizeof tmp - strlen(tmp), "]");
    snprintf(rm_text, rm_cap, "%s", tmp);
    return (int)(p - pos);
}

/* Remove a "+N*riz" / "N*riz" SIB pseudo-index component from bracket text
   (the reference printer omits riz for VEX AMX tile memory operands). */
static void strip_riz(char *rm) {
    char *p = strstr(rm, "riz");
    char *start, *end;
    if (!p) return;
    start = p;
    while (start > rm && ((start[-1] >= '0' && start[-1] <= '9') || start[-1] == '*')) start--;
    end = p + 3;
    if (start > rm && start[-1] == '+') start--;
    else if (end[0] == '+') end++;
    memmove(start, end, strlen(end) + 1);
    if (!strcmp(rm, "[]")) snprintf(rm, 8, "[0x0]");
}

/* Length of a modrm instruction with `imm_size` trailing immediate
   bytes. Returns total length from `start`, or -1 if truncated.
   b4/x4 add EVEX bit4 (bit 16) to mem base/index register numbers. */
static int x86_len_modrm_hi(const uint8_t *d, size_t len, size_t start, size_t pos,
                            int rex, bool addr67, int reg_size, int imm_size,
                            char *rm, size_t rm_cap, int *regf,
                            int64_t *rip_disp, bool *has_rip, uint32_t *imm_out,
                            int b4, int x4, int dscale) {
    int mc = parse_modrm_hi(d, len, pos, rex, addr67, reg_size, rm, rm_cap, regf, rip_disp, has_rip, b4, x4, dscale);
    size_t total;
    if (mc < 0) return -1;
    seg_prefix_mem(rm, rm_cap);
    total = (pos + (size_t)mc + (size_t)imm_size) - start;
    if (imm_out) {
        *imm_out = 0;
        if (imm_size > 0) {
            if (pos + (size_t)mc + (size_t)imm_size > len) return -1;
            *imm_out = rd_le(d, len, pos + (size_t)mc, imm_size);
        }
    }
    if (start + total > len) return -1;
    return (int)total;
}

static int x86_len_modrm(const uint8_t *d, size_t len, size_t start, size_t pos,
                         int rex, bool addr67, int reg_size, int imm_size,
                         char *rm, size_t rm_cap, int *regf,
                         int64_t *rip_disp, bool *has_rip, uint32_t *imm_out) {
    return x86_len_modrm_hi(d, len, start, pos, rex, addr67, reg_size, imm_size,
                            rm, rm_cap, regf, rip_disp, has_rip, imm_out, 0, 0, 0);
}

static int decode_x86(const uint8_t *d, size_t len, size_t off, uint64_t va, Insn *o);
static int decode_0f(const uint8_t *d, size_t len, size_t start, size_t p, int rex,
                     bool op66, bool addr67, bool f2, bool f3, uint64_t va, Insn *o);

static const char *const ALU[8] = { "add","or","adc","sbb","and","sub","xor","cmp" };
static const char *const SHIFT[8] = { "rol","ror","rcl","rcr","shl","shr","db","sar" };

static const char *const V2OVR[2][4][256] = {
    [0][0] = { [0x00]="", [0x01]="", [0x02]="", [0x03]="", [0x04]="", [0x05]="", [0x06]="", [0x07]="", [0x08]="", [0x09]="", [0x0A]="", [0x0B]="", [0x0C]="", [0x0D]="", [0x0E]="", [0x0F]="", [0x10]="", [0x13]="", [0x14]="", [0x15]="", [0x17]="", [0x18]="", [0x1C]="", [0x1D]="", [0x1E]="", [0x20]="", [0x21]="", [0x22]="", [0x23]="", [0x24]="", [0x25]="", [0x28]="", [0x29]="", [0x2B]="", [0x30]="", [0x31]="", [0x32]="", [0x33]="", [0x34]="", [0x35]="", [0x37]="", [0x38]="", [0x39]="", [0x3A]="", [0x3B]="", [0x3C]="", [0x3D]="", [0x3E]="", [0x3F]="", [0x40]="", [0x41]="", [0x45]="", [0x46]="", [0x47]="", [0x50]="vpdpbuud", [0x51]="vpdpbuuds", [0x58]="", [0x59]="", [0x78]="", [0x79]="", [0xC8]="", [0xC9]="", [0xCA]="", [0xCB]="", [0xCC]="", [0xCD]="", [0xCF]="", [0xD2]="vpdpwuud", [0xD3]="vpdpwuuds", [0xDB]="", [0xDC]="", [0xDD]="", [0xDE]="", [0xDF]="" },
    [0][1] = { [0x10]="", [0x14]="", [0x15]="", [0x50]="vpdpbusd", [0x51]="vpdpbusds", [0x52]="vpdpwssd", [0x53]="vpdpwssds", [0xC8]="", [0xC9]="", [0xCA]="", [0xCB]="", [0xCC]="", [0xCD]="" },
    [0][2] = { [0x00]="", [0x01]="", [0x02]="", [0x03]="", [0x04]="", [0x05]="", [0x06]="", [0x07]="", [0x08]="", [0x09]="", [0x0A]="", [0x0B]="", [0x0C]="", [0x0D]="", [0x0E]="", [0x0F]="", [0x10]="", [0x13]="", [0x14]="", [0x15]="", [0x17]="", [0x18]="", [0x1C]="", [0x1D]="", [0x1E]="", [0x20]="", [0x21]="", [0x22]="", [0x23]="", [0x24]="", [0x25]="", [0x28]="", [0x29]="", [0x2B]="", [0x30]="", [0x31]="", [0x32]="", [0x33]="", [0x34]="", [0x35]="", [0x37]="", [0x38]="", [0x39]="", [0x3A]="", [0x3B]="", [0x3C]="", [0x3D]="", [0x3E]="", [0x3F]="", [0x40]="", [0x41]="", [0x45]="", [0x46]="", [0x47]="", [0x50]="vpdpbsud", [0x51]="vpdpbsuds", [0x58]="", [0x59]="", [0x72]="vcvtneps2bf16", [0x78]="", [0x79]="", [0xC8]="", [0xC9]="", [0xCA]="", [0xCB]="", [0xCC]="", [0xCD]="", [0xCF]="", [0xD2]="vpdpwsud", [0xD3]="vpdpwsuds", [0xDB]="", [0xDC]="", [0xDD]="", [0xDE]="", [0xDF]="" },
    [0][3] = { [0x00]="", [0x01]="", [0x02]="", [0x03]="", [0x04]="", [0x05]="", [0x06]="", [0x07]="", [0x08]="", [0x09]="", [0x0A]="", [0x0B]="", [0x0C]="", [0x0D]="", [0x0E]="", [0x0F]="", [0x10]="", [0x13]="", [0x14]="", [0x15]="", [0x17]="", [0x18]="", [0x1C]="", [0x1D]="", [0x1E]="", [0x20]="", [0x21]="", [0x22]="", [0x23]="", [0x24]="", [0x25]="", [0x28]="", [0x29]="", [0x2B]="", [0x30]="", [0x31]="", [0x32]="", [0x33]="", [0x34]="", [0x35]="", [0x37]="", [0x38]="", [0x39]="", [0x3A]="", [0x3B]="", [0x3C]="", [0x3D]="", [0x3E]="", [0x3F]="", [0x40]="", [0x41]="", [0x45]="", [0x46]="", [0x47]="", [0x50]="vpdpbssd", [0x51]="vpdpbssds", [0x58]="", [0x59]="", [0x78]="", [0x79]="", [0xC8]="", [0xC9]="", [0xCA]="", [0xCF]="", [0xD2]="", [0xD3]="", [0xDB]="", [0xDC]="", [0xDD]="", [0xDE]="", [0xDF]="" },
    [1][0] = { [0x00]="", [0x01]="", [0x02]="", [0x03]="", [0x04]="", [0x05]="", [0x06]="", [0x07]="", [0x08]="", [0x09]="", [0x0A]="", [0x0B]="", [0x0C]="", [0x0D]="", [0x0E]="", [0x0F]="", [0x10]="", [0x13]="", [0x14]="", [0x15]="", [0x17]="", [0x18]="", [0x1C]="", [0x1D]="", [0x1E]="", [0x20]="", [0x21]="", [0x22]="", [0x23]="", [0x24]="", [0x25]="", [0x28]="", [0x29]="", [0x2B]="", [0x30]="", [0x31]="", [0x32]="", [0x33]="", [0x34]="", [0x35]="", [0x37]="", [0x38]="", [0x39]="", [0x3A]="", [0x3B]="", [0x3C]="", [0x3D]="", [0x3E]="", [0x3F]="", [0x40]="", [0x41]="", [0x45]="", [0x47]="", [0x58]="", [0x59]="", [0x78]="", [0x79]="", [0xC8]="", [0xC9]="", [0xCA]="", [0xCB]="", [0xCC]="", [0xCD]="", [0xCF]="", [0xD2]="", [0xD3]="", [0xDB]="", [0xDC]="", [0xDD]="", [0xDE]="", [0xDF]="" },
    [1][1] = { [0x0C]="", [0x0D]="", [0x0E]="", [0x0F]="", [0x10]="", [0x13]="", [0x14]="", [0x15]="", [0x18]="", [0x58]="", [0x59]="", [0x78]="", [0x79]="", [0xB4]="vpmadd52luq", [0xB5]="vpmadd52huq", [0xC8]="", [0xC9]="", [0xCA]="", [0xCB]="", [0xCC]="", [0xCD]="", [0xCF]="", [0xD2]="", [0xD3]="" },
    [1][2] = { [0x00]="", [0x01]="", [0x02]="", [0x03]="", [0x04]="", [0x05]="", [0x06]="", [0x07]="", [0x08]="", [0x09]="", [0x0A]="", [0x0B]="", [0x0C]="", [0x0D]="", [0x0E]="", [0x0F]="", [0x10]="", [0x13]="", [0x14]="", [0x15]="", [0x17]="", [0x18]="", [0x1C]="", [0x1D]="", [0x1E]="", [0x20]="", [0x21]="", [0x22]="", [0x23]="", [0x24]="", [0x25]="", [0x28]="", [0x29]="", [0x2B]="", [0x30]="", [0x31]="", [0x32]="", [0x33]="", [0x34]="", [0x35]="", [0x37]="", [0x38]="", [0x39]="", [0x3A]="", [0x3B]="", [0x3C]="", [0x3D]="", [0x3E]="", [0x3F]="", [0x40]="", [0x41]="", [0x45]="", [0x47]="", [0x58]="", [0x59]="", [0x78]="", [0x79]="", [0xC8]="", [0xC9]="", [0xCA]="", [0xCB]="", [0xCC]="", [0xCD]="", [0xCF]="", [0xD2]="", [0xD3]="", [0xDB]="", [0xDC]="", [0xDD]="", [0xDE]="", [0xDF]="" },
    [1][3] = { [0x00]="", [0x01]="", [0x02]="", [0x03]="", [0x04]="", [0x05]="", [0x06]="", [0x07]="", [0x08]="", [0x09]="", [0x0A]="", [0x0B]="", [0x0C]="", [0x0D]="", [0x0E]="", [0x0F]="", [0x10]="", [0x13]="", [0x14]="", [0x15]="", [0x17]="", [0x18]="", [0x1C]="", [0x1D]="", [0x1E]="", [0x20]="", [0x21]="", [0x22]="", [0x23]="", [0x24]="", [0x25]="", [0x28]="", [0x29]="", [0x2B]="", [0x30]="", [0x31]="", [0x32]="", [0x33]="", [0x34]="", [0x35]="", [0x37]="", [0x38]="", [0x39]="", [0x3A]="", [0x3B]="", [0x3C]="", [0x3D]="", [0x3E]="", [0x3F]="", [0x40]="", [0x41]="", [0x45]="", [0x47]="", [0x58]="", [0x59]="", [0x78]="", [0x79]="", [0xC8]="", [0xC9]="", [0xCA]="", [0xCB]="", [0xCC]="", [0xCD]="", [0xCF]="", [0xD2]="", [0xD3]="", [0xDB]="", [0xDC]="", [0xDD]="", [0xDE]="", [0xDF]="" },
};
static const char *const V3OVR[2][4][256] = {
    [0][0] = { [0x02]="", [0x04]="", [0x05]="", [0x06]="", [0x08]="", [0x09]="", [0x0A]="", [0x0B]="", [0x0C]="", [0x0D]="", [0x0E]="", [0x0F]="", [0x14]="", [0x15]="", [0x17]="", [0x18]="", [0x1D]="", [0x20]="", [0x21]="", [0x22]="", [0x38]="", [0x39]="", [0x40]="", [0x41]="", [0x42]="", [0x44]="", [0x46]="", [0x48]="", [0x49]="", [0x4A]="", [0x4B]="", [0x4C]="", [0x60]="", [0x61]="", [0x62]="", [0x63]="", [0xDF]="" },
    [0][1] = { [0x5C]="vfmaddsubps", [0x5D]="vfmaddsubpd", [0x5E]="vfmsubaddps", [0x5F]="vfmsubaddpd", [0x68]="vfmaddps", [0x69]="vfmaddpd", [0x6A]="vfmaddss", [0x6B]="vfmaddsd", [0x6C]="vfmsubps", [0x6D]="vfmsubpd", [0x6E]="vfmsubss", [0x6F]="vfmsubsd", [0x78]="vfnmaddps", [0x79]="vfnmaddpd", [0x7A]="vfnmaddss", [0x7B]="vfnmaddsd", [0x7C]="vfnmsubps", [0x7D]="vfnmsubpd", [0x7E]="vfnmsubss", [0x7F]="vfnmsubsd" },
    [0][2] = { [0x02]="", [0x04]="", [0x05]="", [0x06]="", [0x08]="", [0x09]="", [0x0A]="", [0x0B]="", [0x0C]="", [0x0D]="", [0x0E]="", [0x0F]="", [0x14]="", [0x15]="", [0x17]="", [0x18]="", [0x1D]="", [0x20]="", [0x21]="", [0x22]="", [0x38]="", [0x39]="", [0x40]="", [0x41]="", [0x42]="", [0x44]="", [0x46]="", [0x48]="", [0x49]="", [0x4A]="", [0x4B]="", [0x4C]="", [0x60]="", [0x61]="", [0x62]="", [0x63]="", [0xDF]="" },
    [0][3] = { [0x02]="", [0x04]="", [0x05]="", [0x06]="", [0x08]="", [0x09]="", [0x0A]="", [0x0B]="", [0x0C]="", [0x0D]="", [0x0E]="", [0x0F]="", [0x14]="", [0x15]="", [0x17]="", [0x18]="", [0x1D]="", [0x20]="", [0x21]="", [0x22]="", [0x38]="", [0x39]="", [0x40]="", [0x41]="", [0x42]="", [0x44]="", [0x46]="", [0x48]="", [0x49]="", [0x4A]="", [0x4B]="", [0x4C]="", [0x60]="", [0x61]="", [0x62]="", [0x63]="", [0xDF]="" },
    [1][0] = { [0x00]="", [0x01]="", [0x02]="", [0x04]="", [0x05]="", [0x06]="", [0x08]="", [0x09]="", [0x0A]="", [0x0B]="", [0x0C]="", [0x0D]="", [0x0E]="", [0x0F]="", [0x14]="", [0x15]="", [0x17]="", [0x18]="", [0x1D]="", [0x20]="", [0x21]="", [0x22]="", [0x38]="", [0x39]="", [0x40]="", [0x41]="", [0x42]="", [0x44]="", [0x46]="", [0x48]="", [0x49]="", [0x4A]="", [0x4B]="", [0x4C]="", [0x60]="", [0x61]="", [0x62]="", [0x63]="", [0xCE]="", [0xCF]="", [0xDF]="" },
    [1][1] = { [0x02]="", [0x04]="", [0x05]="", [0x06]="", [0x18]="", [0x1D]="", [0x38]="", [0x39]="", [0x46]="", [0x4A]="", [0x4B]="", [0x4C]="", [0x5C]="vfmaddsubps", [0x5D]="vfmaddsubpd", [0x5E]="vfmsubaddps", [0x5F]="vfmsubaddpd", [0x68]="vfmaddps", [0x69]="vfmaddpd", [0x6A]="vfmaddss", [0x6B]="vfmaddsd", [0x6C]="vfmsubps", [0x6D]="vfmsubpd", [0x6E]="vfmsubss", [0x6F]="vfmsubsd", [0x78]="vfnmaddps", [0x79]="vfnmaddpd", [0x7A]="vfnmaddss", [0x7B]="vfnmaddsd", [0x7C]="vfnmsubps", [0x7D]="vfnmsubpd", [0x7E]="vfnmsubss", [0x7F]="vfnmsubsd" },
    [1][2] = { [0x00]="", [0x01]="", [0x02]="", [0x04]="", [0x05]="", [0x06]="", [0x08]="", [0x09]="", [0x0A]="", [0x0B]="", [0x0C]="", [0x0D]="", [0x0E]="", [0x0F]="", [0x14]="", [0x15]="", [0x17]="", [0x18]="", [0x1D]="", [0x20]="", [0x21]="", [0x22]="", [0x38]="", [0x39]="", [0x40]="", [0x41]="", [0x42]="", [0x44]="", [0x46]="", [0x48]="", [0x49]="", [0x4A]="", [0x4B]="", [0x4C]="", [0x60]="", [0x61]="", [0x62]="", [0x63]="", [0xCE]="", [0xCF]="", [0xDF]="" },
    [1][3] = { [0x00]="", [0x01]="", [0x02]="", [0x04]="", [0x05]="", [0x06]="", [0x08]="", [0x09]="", [0x0A]="", [0x0B]="", [0x0C]="", [0x0D]="", [0x0E]="", [0x0F]="", [0x14]="", [0x15]="", [0x17]="", [0x18]="", [0x1D]="", [0x20]="", [0x21]="", [0x22]="", [0x38]="", [0x39]="", [0x40]="", [0x41]="", [0x42]="", [0x44]="", [0x46]="", [0x48]="", [0x49]="", [0x4A]="", [0x4B]="", [0x4C]="", [0x60]="", [0x61]="", [0x62]="", [0x63]="", [0xCE]="", [0xCF]="", [0xDF]="" },
};
/* Shared 0F38/0F3A naming for SSE and VEX forms. *form:
   0 dest,rm | 1 rm,dest | 2 dest,src1,rm | 3 dest,src1,rm,imm |
   4 dest,rm,imm | 7 dest,src1,rm(gp) | 9 rm(gp),dest | 10 rm(gp),dest,imm |
   12 rm(vec),dest,imm. SSE (non-VEX) collapses src1 forms to dest,rm. */
static const char *map38_name(int opc, int w, int *form) {
    static const char *const N38[256] = {
        [0x00]="pshufb",[0x01]="phaddw",[0x02]="phaddd",[0x03]="phaddsw",
        [0x04]="pmaddubsw",[0x05]="phsubw",[0x06]="phsubd",[0x07]="phsubsw",
        [0x08]="psignb",[0x09]="psignw",[0x0A]="psignd",[0x0B]="pmulhrsw",
        [0x0C]="permilps",[0x0D]="permilpd",[0x0E]="testps",[0x0F]="testpd",
        [0x10]="pblendvb",[0x13]="cvtph2ps",[0x14]="blendvps",[0x15]="blendvpd",
        [0x17]="ptest",[0x18]="broadcastss",[0x19]="broadcastsd",[0x1A]="broadcastf128",
        [0x5A]="broadcasti128",
        [0x1C]="pabsb",[0x1D]="pabsw",[0x1E]="pabsd",
        [0x20]="pmovsxbw",[0x21]="pmovsxbd",[0x22]="pmovsxbq",
        [0x23]="pmovsxwd",[0x24]="pmovsxwq",[0x25]="pmovsxdq",
        [0x28]="pmuldq",[0x29]="pcmpeqq",[0x2A]="movntdqa",[0x2B]="packusdw",
        [0x2C]="maskmovps",[0x2D]="maskmovpd",[0x2E]="maskmovps",[0x2F]="maskmovpd",
        [0x30]="pmovzxbw",[0x31]="pmovzxbd",[0x32]="pmovzxbq",
        [0x33]="pmovzxwd",[0x34]="pmovzxwq",[0x35]="pmovzxdq",
        [0x37]="pcmpgtq",
        [0x38]="pminsb",[0x39]="pminsd",[0x3A]="pminuw",[0x3B]="pminud",
        [0x3C]="pmaxsb",[0x3D]="pmaxsd",[0x3E]="pmaxuw",[0x3F]="pmaxud",
        [0x40]="pmulld",[0x41]="phminposuw",
        [0x58]="pbroadcastd",[0x59]="pbroadcastq",[0x78]="pbroadcastb",[0x79]="pbroadcastw",
        [0xC8]="sha1nexte",[0xC9]="sha1msg1",[0xCA]="sha1msg2",[0xCB]="sha256rnds2",
        [0xCC]="sha256msg1",[0xCD]="sha256msg2",
        [0xCF]="gf2p8mulb",[0xD2]="pdpwusd",[0xD3]="pdpwusds",
        [0xDB]="aesimc",[0xDC]="aesenc",[0xDD]="aesenclast",
        [0xDE]="aesdec",[0xDF]="aesdeclast"
    };
    static const int8_t F38[256] = {
        [0x00]=2,[0x01]=2,[0x02]=2,[0x03]=2,[0x04]=2,[0x05]=2,[0x06]=2,[0x07]=2,
        [0x08]=2,[0x09]=2,[0x0A]=2,[0x0B]=2,[0x0C]=2,[0x0D]=2,
        [0x10]=2,[0x14]=2,[0x15]=2,
        [0x28]=2,[0x29]=2,[0x2B]=2,[0x2C]=2,[0x2D]=2,[0x2E]=14,[0x2F]=14,
        [0x37]=2,[0x38]=2,[0x39]=2,[0x3A]=2,[0x3B]=2,[0x3C]=2,[0x3D]=2,[0x3E]=2,[0x3F]=2,
        [0x40]=2,[0xCB]=2,[0xCF]=2,[0xD2]=2,[0xD3]=2,[0xDC]=2,[0xDD]=2,[0xDE]=2,[0xDF]=2
    };
    if (opc == 0x45) { *form = 2; return w ? "psrlvq" : "psrlvd"; }
    if (opc == 0x46) { if (w) return NULL; *form = 2; return "psravd"; }
    if (opc == 0x47) { *form = 2; return w ? "psllvq" : "psllvd"; }
    if (opc == 0x16) { if (w) return NULL; *form = 2; return "permps"; }
    if (opc == 0x36) { if (w) return NULL; *form = 2; return "permd"; }
    if (opc == 0x8C) { *form = 2; return w ? "pmaskmovq" : "pmaskmovd"; }
    if (opc == 0x8E) { *form = 14; return w ? "pmaskmovq" : "pmaskmovd"; }
    if (!N38[opc]) return NULL;
    *form = F38[opc] ? F38[opc] : 0;
    return N38[opc];
}

static const char *map3a_name(int opc, int w, int is_vex, int *form) {
    static const char *const N3A[256] = {
        [0x02]="pblendd",[0x04]="permilps",[0x05]="permilpd",
        [0x06]="perm2f128",[0x46]="perm2i128",
        [0x08]="roundps",[0x09]="roundpd",[0x0A]="roundss",[0x0B]="roundsd",
        [0x0C]="blendps",[0x0D]="blendpd",[0x0E]="pblendw",[0x0F]="palignr",
        [0x14]="pextrb",[0x15]="pextrw",[0x16]="pextrd",[0x17]="extractps",
        [0x18]="insertf128",[0x19]="extractf128",[0x1D]="cvtps2ph",
        [0x38]="inserti128",[0x39]="extracti128",
        [0x20]="pinsrb",[0x21]="insertps",[0x22]="pinsrd",
        [0x40]="dpps",[0x41]="dppd",[0x42]="mpsadbw",[0x44]="pclmulqdq",
        [0x48]="permil2ps",[0x49]="permil2pd",
        [0x4A]="blendvps",[0x4B]="blendvpd",[0x4C]="pblendvb",
        [0x60]="pcmpestrm",[0x61]="pcmpestri",[0x62]="pcmpistrm",[0x63]="pcmpistri",
        [0xCC]="sha1rnds4",
        [0xCE]="gf2p8affineqb",[0xCF]="gf2p8affineinvqb",[0xDF]="aeskeygenassist"
    };
    static const int8_t F3A[256] = {
        [0x02]=3,[0x04]=4,[0x05]=4,[0x06]=3,[0x46]=3,
        [0x08]=4,[0x09]=4,[0x0A]=3,[0x0B]=3,[0x0C]=3,[0x0D]=3,[0x0E]=3,[0x0F]=3,
        [0x14]=10,[0x15]=10,[0x16]=10,[0x17]=10,[0x18]=3,[0x19]=12,[0x1D]=12,[0x38]=3,[0x39]=12,
        [0x20]=7,[0x21]=3,[0x22]=7,[0x40]=3,[0x41]=3,[0x42]=3,[0x44]=3,
        [0x48]=3,[0x49]=3,
        [0x4A]=31,[0x4B]=31,[0x4C]=31,
        [0x60]=4,[0x61]=4,[0x62]=4,[0x63]=4,[0xCC]=4,[0xCE]=3,[0xCF]=3,[0xDF]=4
    };
    if (opc == 0x00 || opc == 0x01) { /* permq/permpd: VEX.W1 only */
        if (!is_vex || !w) return NULL;
        *form = 4;
        return opc == 0x00 ? "permq" : "permpd";
    }
    if (!N3A[opc]) return NULL;
    if (!is_vex && (opc == 0x02 || opc == 0x04 || opc == 0x05 ||
                    opc == 0x06 || opc == 0x18 || opc == 0x19 || opc == 0x1D ||
                    opc == 0x38 || opc == 0x39 ||
                    opc == 0x46 || opc == 0x48 || opc == 0x49 || opc == 0x4A || opc == 0x4B ||
                    opc == 0x4C)) return NULL;
    if (w && (opc == 0x02 || opc == 0x04 || opc == 0x05 || opc == 0x06 || opc == 0x18 ||
              opc == 0x19 || opc == 0x38 || opc == 0x39 || opc == 0x46 ||
              opc == 0x1D || opc == 0x4A || opc == 0x4B || opc == 0x4C)) return NULL;
    if (is_vex && !w && (opc == 0xCE || opc == 0xCF)) return NULL;
    if (is_vex && opc == 0xCC) return NULL; /* sha1rnds4 is SSE-only */
    *form = F3A[opc];
    if (opc == 0x16) return w ? "pextrq" : "pextrd";
    if (opc == 0x22) return w ? "pinsrq" : "pinsrd";
    return N3A[opc];
}

/* EVEX.b=1 validity bitmap (broadcast for mem forms, static-rounding for
   reg forms), probed exhaustively against the reference decoder.
   Bit index: ((((map-1)*4+pp)*2+W)*3+LL)*2+mod3)*256+opc. */
static bool evex_b1_ok(int map, int pp, int w, int ll, int mod3, int opc) {
    static const uint8_t EVEX_B1[6144] = {
        0,0,48,0,0,0,0,0,0,0,242,255,0,0,0,3,0,0,0,0,0,0,0,0,
        68,0,0,0,0,0,0,0,0,0,0,0,0,192,0,0,0,0,2,255,0,0,0,3,
        0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,0,0,48,0,0,0,0,0,
        0,0,242,255,0,0,0,3,0,0,0,0,0,0,0,0,68,0,0,0,0,0,0,0,
        0,0,0,0,0,192,0,0,0,0,2,255,0,0,0,3,0,0,0,0,0,0,0,0,
        4,0,0,0,0,0,0,0,0,0,48,0,0,0,0,0,0,0,242,255,0,0,0,3,
        0,0,0,0,0,0,0,0,68,0,0,0,0,0,0,0,0,0,0,0,0,192,0,0,
        0,0,2,255,0,0,0,3,0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,
        0,0,48,0,0,0,0,0,0,0,242,255,0,0,0,3,0,0,0,0,0,0,0,0,
        68,0,0,0,0,0,0,0,0,0,0,0,0,192,0,0,0,0,2,255,0,0,0,3,
        0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,8,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,8,0,0,0,3,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,8,0,0,0,3,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,8,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,8,0,0,0,3,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,8,0,0,0,3,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,8,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,8,0,0,0,3,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,8,68,12,69,15,
        0,0,0,0,0,0,0,0,0,0,0,136,0,136,0,68,0,0,0,0,0,0,0,0,
        0,0,0,8,0,0,0,15,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,8,68,12,69,15,0,0,0,0,0,0,0,0,
        0,0,0,136,0,136,0,68,0,0,0,0,0,0,0,0,0,0,0,8,0,0,0,15,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,8,68,12,69,15,0,0,0,0,0,0,0,0,0,0,0,136,0,136,0,68,
        0,0,0,0,0,0,0,0,0,0,0,8,0,0,0,15,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,8,68,12,69,15,
        0,0,0,0,0,0,0,0,0,0,0,136,0,136,0,68,0,0,0,0,0,0,0,0,
        0,0,0,8,0,0,0,15,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,48,0,0,0,0,0,0,0,242,255,0,48,4,15,0,0,0,0,0,0,0,0,
        68,0,16,136,64,136,16,8,0,0,0,0,0,192,0,0,0,0,2,255,0,0,0,15,
        0,0,0,0,0,0,0,0,4,0,0,0,64,0,0,0,0,0,48,0,0,0,0,0,
        0,0,242,247,0,48,4,15,0,0,0,0,0,0,0,0,68,0,16,136,64,136,16,8,
        0,0,0,0,0,192,0,0,0,0,2,247,0,0,0,15,0,0,0,0,0,0,0,0,
        4,0,0,0,64,0,0,0,0,0,48,0,0,0,0,0,0,0,242,247,0,48,4,15,
        0,0,0,0,0,0,0,0,68,0,16,136,64,136,16,8,0,0,0,0,0,192,0,0,
        0,0,2,247,0,0,0,15,0,0,0,0,0,0,0,0,4,0,0,0,64,0,0,0,
        0,0,48,0,0,0,0,0,0,0,242,247,0,48,4,15,0,0,0,0,0,0,0,0,
        68,0,16,136,64,136,16,8,0,0,0,0,0,192,0,0,0,0,2,247,0,0,0,15,
        0,0,0,0,0,0,0,0,4,0,0,0,64,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,8,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,
        0,0,0,0,0,244,0,0,0,0,2,255,0,0,0,11,0,0,0,0,0,0,0,0,
        4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,8,0,0,0,4,
        0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,0,0,0,0,0,244,0,0,
        0,0,2,255,0,0,0,11,0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,8,0,0,0,4,0,0,0,0,0,0,0,0,
        0,0,0,0,64,0,0,0,0,0,0,0,0,244,0,0,0,0,2,255,0,0,0,11,
        0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,8,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,
        0,0,0,0,0,244,0,0,0,0,2,255,0,0,0,11,0,0,0,0,0,0,0,0,
        4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,4,
        0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,0,0,0,0,0,52,0,0,
        0,0,0,0,0,0,0,15,0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,0,
        0,0,0,0,64,0,0,0,0,0,0,0,0,52,0,0,0,0,0,0,0,0,0,15,
        0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,
        0,0,0,0,0,52,0,0,0,0,0,0,0,0,0,15,0,0,0,0,0,0,0,0,
        0,0,0,0,64,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,4,
        0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,0,0,0,0,0,52,0,0,
        0,0,0,0,0,0,0,15,0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,48,0,0,0,0,0,0,0,0,0,7,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,48,0,0,0,0,0,0,0,0,0,7,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,4,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,48,0,0,
        0,0,0,0,0,0,0,7,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,48,0,0,0,0,0,0,0,0,0,7,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,
        0,0,0,0,0,244,0,0,0,0,2,247,0,0,0,15,0,0,0,0,0,0,0,0,
        4,0,0,0,64,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,4,
        0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,0,0,0,0,0,244,0,0,
        0,0,2,247,0,0,0,15,0,0,0,0,0,0,0,0,4,0,0,0,64,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,0,
        0,0,0,0,64,0,0,0,0,0,0,0,0,244,0,0,0,0,2,247,0,0,0,15,
        0,0,0,0,0,0,0,0,4,0,0,0,64,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,
        0,0,0,0,0,244,0,0,0,0,2,247,0,0,0,15,0,0,0,0,0,0,0,0,
        4,0,0,0,64,0,0,0,0,0,0,0,0,0,0,0,0,0,7,0,0,0,16,0,
        0,0,0,0,0,0,0,0,0,0,12,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,7,0,0,0,16,0,0,0,0,0,0,0,0,0,
        0,0,12,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,7,0,0,0,16,0,0,0,0,0,0,0,0,0,0,0,12,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,7,0,0,0,16,0,
        0,0,0,0,0,0,0,0,0,0,12,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,16,48,64,128,24,0,170,
        245,80,47,0,176,0,202,192,0,0,192,85,192,85,192,85,16,0,12,0,0,0,0,0,
        0,0,8,0,0,48,0,0,12,0,0,0,128,0,0,0,0,0,192,255,192,255,192,255,
        0,61,0,0,0,0,0,0,0,16,112,64,128,24,64,170,245,80,47,0,176,0,202,192,
        0,0,192,85,192,85,192,85,16,0,12,0,0,0,0,0,0,0,8,0,0,48,0,0,
        12,0,0,0,128,0,0,0,0,0,192,255,192,255,192,255,0,61,0,0,0,0,0,0,
        0,16,112,64,128,24,64,170,245,80,47,0,176,0,202,192,0,0,192,85,192,85,192,85,
        16,21,12,0,0,0,0,0,0,0,8,0,0,48,0,0,12,0,0,0,128,0,0,0,
        0,0,192,255,192,255,192,255,0,61,0,0,0,0,0,0,0,16,112,64,128,24,64,170,
        245,80,47,0,176,0,202,192,0,0,192,85,192,85,192,85,16,21,12,0,0,0,0,0,
        0,0,8,0,0,48,0,0,12,0,0,0,128,0,0,0,0,0,192,255,192,255,192,255,
        0,61,0,0,0,0,0,0,0,32,48,128,128,19,128,170,245,80,32,0,48,0,202,192,
        8,0,192,85,192,85,240,85,16,0,0,0,0,0,0,0,0,0,0,0,0,48,0,0,
        12,0,0,0,0,0,0,0,0,0,192,255,192,255,192,255,0,61,0,0,0,0,0,0,
        0,32,112,128,128,19,192,170,245,80,32,0,48,0,202,192,8,0,192,85,192,85,240,85,
        16,0,0,0,0,0,0,0,0,0,0,0,0,48,0,0,12,0,0,0,0,0,0,0,
        0,0,192,255,192,255,192,255,0,61,0,0,0,0,0,0,0,32,112,128,128,19,192,170,
        245,80,32,0,48,0,202,192,8,0,192,85,192,85,240,85,16,21,0,0,0,0,0,0,
        0,0,0,0,0,48,0,0,12,0,0,0,0,0,0,0,0,0,192,255,192,255,192,255,
        0,61,0,0,0,0,0,0,0,32,112,128,128,19,192,170,245,80,32,0,48,0,202,192,
        8,0,192,85,192,85,240,85,16,21,0,0,0,0,0,0,0,0,0,0,0,48,0,0,
        12,0,0,0,0,0,0,0,0,0,192,255,192,255,192,255,0,61,0,0,0,0,0,0,
        0,0,0,0,128,0,0,0,0,0,7,0,0,0,20,0,0,0,0,0,0,0,0,0,
        0,0,12,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,128,0,0,0,
        0,0,7,0,0,0,20,0,0,0,0,0,0,0,0,0,0,0,12,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,128,0,0,0,0,0,7,0,0,0,20,0,
        0,0,0,0,0,0,0,0,0,0,12,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,128,0,0,0,0,0,7,0,0,0,20,0,0,0,0,0,0,0,0,0,
        0,0,12,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,128,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,128,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,128,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,128,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,3,0,0,1,20,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,3,0,0,1,20,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,3,0,0,1,20,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,3,0,0,1,20,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,64,0,0,0,
        0,0,68,0,64,0,0,0,0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,
        0,5,0,0,192,0,0,0,0,0,204,0,0,0,0,0,0,0,0,0,0,0,0,0,
        4,0,0,0,0,0,0,0,0,1,0,0,64,0,0,0,0,0,68,0,64,0,0,0,
        0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,0,5,0,0,192,0,0,0,
        0,0,204,0,0,0,0,0,0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,
        0,1,0,0,64,0,0,0,0,0,68,0,64,0,0,0,0,0,0,0,0,0,0,0,
        4,0,0,0,0,0,0,0,0,5,0,0,192,0,0,0,0,0,204,0,0,0,0,0,
        0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,0,1,0,0,64,0,0,0,
        0,0,68,0,64,0,0,0,0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,
        0,5,0,0,192,0,0,0,0,0,204,0,0,0,0,0,0,0,0,0,0,0,0,0,
        4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        24,1,0,192,96,0,0,0,0,0,85,0,64,0,10,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,5,0,32,192,0,0,0,0,0,255,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,24,1,0,192,104,0,0,0,
        8,0,85,0,64,0,10,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,5,0,32,192,0,0,0,0,0,255,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,24,1,0,192,104,0,0,0,8,0,85,0,64,0,10,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,5,0,32,192,0,0,0,
        0,0,255,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        24,1,0,192,104,0,0,0,8,0,85,0,64,0,10,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,5,0,32,192,0,0,0,0,0,255,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,40,2,0,192,96,0,0,0,
        0,0,85,0,64,0,10,0,0,0,0,0,0,0,0,0,0,192,0,0,0,0,0,0,
        0,10,0,0,192,0,0,0,0,0,255,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,43,2,0,192,104,0,0,0,8,0,85,0,64,0,10,0,
        0,0,0,0,0,0,0,0,0,192,0,0,0,0,0,0,0,10,0,0,192,0,0,0,
        0,0,255,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        43,2,0,192,104,0,0,0,8,0,85,0,64,0,10,0,0,0,0,0,0,0,0,0,
        0,192,0,0,0,0,0,0,0,10,0,0,192,0,0,0,0,0,255,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,43,2,0,192,104,0,0,0,
        8,0,85,0,64,0,10,0,0,0,0,0,0,0,0,0,0,192,0,0,0,0,0,0,
        0,10,0,0,192,0,0,0,0,0,255,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,64,0,0,0,
        0,0,68,0,64,0,0,0,0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,1,0,0,64,0,0,0,0,0,68,0,64,0,0,0,
        0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,1,0,0,64,0,0,0,0,0,68,0,64,0,0,0,0,0,0,0,0,0,0,0,
        4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,64,0,0,0,
        0,0,68,0,64,0,0,0,0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    };
    unsigned idx = (((((unsigned)(map - 1) * 4 + (unsigned)pp) * 2 + (unsigned)w) * 4 +
                     (unsigned)ll) * 2 + (unsigned)mod3) * 256 + (unsigned)opc;
    return (EVEX_B1[idx >> 3] >> (idx & 7)) & 1;
}

/* EVEX reg-reg rounding forms taking plain {sae} instead of {rn/rd/ru/rz-sae}
   (bit index: (((map-1)*4+pp)*2+W)*256+opc; probed exhaustively). A form takes
   a decoration iff it survives the EVEX.b bitmap gate with mod3+b=1. */
static bool evex_sae_plain(int map, int pp, int w, int opc) {
    static const uint8_t EVEX_SAE_PLAIN[768] = {
        0,0,0,0,0,192,0,0,0,0,0,164,0,0,0,1,0,0,0,0,0,0,0,0,
        4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,5,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,192,0,0,0,0,0,160,0,0,0,5,0,0,0,0,0,0,0,0,
        4,0,0,0,64,0,0,0,0,0,0,0,0,208,0,0,0,0,0,172,0,0,0,1,
        0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,16,0,0,
        0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,16,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,208,0,0,0,0,0,160,0,0,0,1,
        0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,8,0,0,0,0,0,12,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,61,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        12,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,61,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,5,0,0,192,0,0,0,0,0,204,0,0,0,0,0,
        0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,5,0,32,192,0,0,0,0,0,255,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,10,0,0,192,0,0,0,0,0,255,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    };
    unsigned idx = (((unsigned)(map - 1) * 4 + (unsigned)pp) * 2 + (unsigned)w) * 256 + (unsigned)opc;
    return (EVEX_SAE_PLAIN[idx >> 3] >> (idx & 7)) & 1;
}

/* EVEX forms the reference decoder rejects when a writemask is present
   (key = map<<12 | pp<<10 | W<<8 | opcode; probed exhaustively). */
static bool evex_nomask(int map, int pp, int w, int opc) {
    static const uint16_t NM[87] = {
        0x1012, 0x1016, 0x14c4, 0x14f6, 0x1512, 0x1516, 0x15c4, 0x15f6, 0x182a, 0x187b,
        0x192a, 0x197b, 0x1c2a, 0x1c7b, 0x1d2a, 0x1d7b, 0x20f2, 0x20f5, 0x20f7, 0x21f2,
        0x21f5, 0x21f7, 0x24dc, 0x24dd, 0x24de, 0x24df, 0x24e0, 0x24e1, 0x24e2, 0x24e3,
        0x24e4, 0x24e5, 0x24e6, 0x24e7, 0x24e8, 0x24e9, 0x24ea, 0x24eb, 0x24ec, 0x24ed,
        0x24ee, 0x24ef, 0x24f7, 0x25dc, 0x25dd, 0x25de, 0x25df, 0x25e0, 0x25e1, 0x25e2,
        0x25e3, 0x25e4, 0x25e5, 0x25e6, 0x25e7, 0x25e8, 0x25e9, 0x25ea, 0x25eb, 0x25ec,
        0x25ed, 0x25ee, 0x25ef, 0x25f2, 0x25f5, 0x25f7, 0x28da, 0x28f5, 0x28f7, 0x29f5,
        0x29f7, 0x2c68, 0x2cda, 0x2cf5, 0x2cf6, 0x2cf7, 0x2d68, 0x2df5, 0x2df6, 0x2df7,
        0x3420, 0x3421, 0x3422, 0x3444, 0x3520, 0x3522, 0x3544 };
    unsigned key = (unsigned)((map << 12) | (pp << 10) | (w << 8) | opc);
    size_t i;
    for (i = 0; i < 87; i++) if (NM[i] == key) return true;
    return false;
}
static void fmt_gpreg5(char *buf, size_t cap, int n, int sz) {
    if (n < 0 || n >= 16) {
        if (sz >= 8) snprintf(buf, cap, "r%u", (unsigned)(n & 31));
        else if (sz == 4) snprintf(buf, cap, "r%ud", (unsigned)(n & 31));
        else if (sz == 2) snprintf(buf, cap, "r%uw", (unsigned)(n & 31));
        else snprintf(buf, cap, "r%ub", (unsigned)(n & 31));
        return;
    }
    snprintf(buf, cap, "%s", reg_name(n, sz, true));
}
static int decode_x86(const uint8_t *d, size_t len, size_t off, uint64_t va, Insn *o) {
    size_t p = off;
    size_t rex_pos = (size_t)-1;
    int rex = 0, op, nprefix = 0, L = 1, regf = 0, mc, opsz;
    bool op66 = false, addr67 = false, f2 = false, f3 = false, has_rip = false;
    int64_t rip_disp = 0;
    char rm[96]; uint32_t imm = 0;
    char ib[32];
    memset(o, 0, sizeof *o);
    x86_seg = 0;
    if (off >= len) { fallback_db(o, d, len, off); return 1; }
    while (p < len && nprefix < 15) {
        uint8_t b = d[p];
        if (b == 0x66) op66 = true;
        else if (b == 0x67) addr67 = true;
        else if (b == 0xF3) f3 = true;
        else if (b == 0xF2) f2 = true;
        else if (b == 0x2E || b == 0x36 || b == 0x3E || b == 0x26 || b == 0x64 || b == 0x65) { x86_seg = b; }
        else if (b == 0xF0) { /* lock: consumed, not displayed */ }
        else if (b >= 0x40 && b <= 0x4F) { rex = b; rex_pos = p; }
        else break;
        p++; nprefix++;
    }
    if (rex_pos + 1 != p) rex = 0; /* REX applies only immediately before the opcode */
    if (p >= len) { fallback_db(o, d, len, off); return 1; }
    op = d[p++];
    opsz = (rex & 8) ? 8 : (op66 ? 2 : 4);

    if (op == 0x0F) return decode_0f(d, len, off, p, rex, op66, addr67, f2, f3, va, o);

    /* ALU block 0x00-0x3F (forms 0-5) */
    if (op < 0x40 && (op & 7) <= 5) {
        const char *mn = ALU[(op >> 3) & 7];
        int sub = op & 7;
        if (sub <= 3) {
            int rs = (sub & 1) ? opsz : 1;
            L = x86_len_modrm(d, len, off, p, rex, addr67, rs, 0, rm, sizeof rm,
                              &regf, &rip_disp, &has_rip, NULL);
            if (L < 0) { fallback_db(o, d, len, off); return 1; }
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
            if (sub < 2) snprintf(o->operands, sizeof o->operands, "%s, %s", rm, reg_name(regf, rs, rex != 0));
            else snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(regf, rs, rex != 0), rm);
            goto done;
        }
        if (sub == 4) {
            if (p + 1 > len) { fallback_db(o, d, len, off); return 1; }
            L = (int)(p + 1 - off);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
            fmt_simm(ib, sizeof ib, (int64_t)(int8_t)d[p]);
            snprintf(o->operands, sizeof o->operands, "al, %s", ib);
            goto done;
        }
        /* sub == 5: accumulator, imm32/16 */
        {
            int isz = (op66 && !(rex & 8)) ? 2 : 4;
            if (p + (size_t)isz > len) { fallback_db(o, d, len, off); return 1; }
            imm = rd_le(d, len, p, isz);
            L = (int)(p + (size_t)isz - off);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
            if (isz == 4 && (rex & 8)) fmt_simm(ib, sizeof ib, (int64_t)(int32_t)imm); else fmt_hex(ib, sizeof ib, imm);
            snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(0, opsz, rex != 0), ib);
            goto done;
        }
    }
    if (op >= 0x50 && op <= 0x57) {
        int r = (op & 7) | ((rex & 1) ? 8 : 0);
        L = (int)(p - off);
        snprintf(o->mnemonic, sizeof o->mnemonic, "push");
        snprintf(o->operands, sizeof o->operands, "%s", reg_name(r, ((rex & 8) || !op66) ? 8 : 2, rex != 0));
        goto done;
    }
    if (op >= 0x58 && op <= 0x5F) {
        int r = (op & 7) | ((rex & 1) ? 8 : 0);
        L = (int)(p - off);
        snprintf(o->mnemonic, sizeof o->mnemonic, "pop");
        snprintf(o->operands, sizeof o->operands, "%s", reg_name(r, ((rex & 8) || !op66) ? 8 : 2, rex != 0));
        goto done;
    }
    if (op == 0x63) { /* movsxd */
        L = x86_len_modrm(d, len, off, p, rex, addr67, 4, 0, rm, sizeof rm,
                          &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, off); return 1; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "movsxd");
        snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(regf, opsz, rex != 0), rm);
        goto done;
    }
    if (op == 0x68 || op == 0x6A) { /* push imm */
        int isz = (op == 0x68) ? ((op66 && !(rex & 8)) ? 2 : 4) : 1;
        int64_t v;
        if (p + (size_t)isz > len) { fallback_db(o, d, len, off); return 1; }
        imm = rd_le(d, len, p, isz);
        v = (isz == 1) ? (int64_t)(int8_t)imm : (isz == 4 && (rex & 8)) ? (int64_t)(int32_t)imm : (int64_t)imm;
        L = (int)(p + (size_t)isz - off);
        snprintf(o->mnemonic, sizeof o->mnemonic, "push");
        fmt_simm(ib, sizeof ib, v);
        snprintf(o->operands, sizeof o->operands, "%s", ib);
        goto done;
    }
    if (op == 0x69 || op == 0x6B) { /* imul r, rm, imm */
        int isz = (op == 0x69) ? ((op66 && !(rex & 8)) ? 2 : 4) : 1;
        L = x86_len_modrm(d, len, off, p, rex, addr67, opsz, isz, rm, sizeof rm,
                          &regf, &rip_disp, &has_rip, &imm);
        if (L < 0) { fallback_db(o, d, len, off); return 1; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "imul");
        if (isz == 1) fmt_simm(ib, sizeof ib, (int64_t)(int8_t)imm);
        else if (isz == 4 && (rex & 8)) fmt_simm(ib, sizeof ib, (int64_t)(int32_t)imm);
        else fmt_hex(ib, sizeof ib, imm);
        snprintf(o->operands, sizeof o->operands, "%s, %s, %s", reg_name(regf, opsz, rex != 0), rm, ib);
        goto done;
    }
    if (op >= 0x70 && op <= 0x7F) { /* jcc rel8 */
        int32_t rel;
        if (p + 1 > len) { fallback_db(o, d, len, off); return 1; }
        rel = (int8_t)d[p];
        L = (int)(p + 1 - off);
        snprintf(o->mnemonic, sizeof o->mnemonic, "j%s", CCR[op & 15]);
        fmt_hex(ib, sizeof ib, va + (uint64_t)L + (int64_t)rel);
        snprintf(o->operands, sizeof o->operands, "%s", ib);
        o->is_branch = true; o->has_target = true;
        o->target = va + (uint64_t)L + (int64_t)rel;
        goto done;
    }
    if (op == 0x80 || op == 0x81 || op == 0x83) { /* group 1 imm */
        int isz = (op == 0x81) ? ((op66 && !(rex & 8)) ? 2 : 4) : 1;
        int rs = (op == 0x80) ? 1 : opsz;
        L = x86_len_modrm(d, len, off, p, rex, addr67, rs, isz, rm, sizeof rm,
                          &regf, &rip_disp, &has_rip, &imm);
        if (L < 0) { fallback_db(o, d, len, off); return 1; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", ALU[regf & 7]);
        {
            if (isz == 1) fmt_simm(ib, sizeof ib, (int64_t)(int8_t)imm);
            else if (isz == 4 && (rex & 8)) fmt_simm(ib, sizeof ib, (int64_t)(int32_t)imm);
            else fmt_hex(ib, sizeof ib, imm);
        }
        snprintf(o->operands, sizeof o->operands, "%s, %s", rm, ib);
        goto done;
    }
    if (op == 0x84 || op == 0x85 || op == 0x86 || op == 0x87) { /* test/xchg */
        int rs = (op & 1) ? opsz : 1;
        L = x86_len_modrm(d, len, off, p, rex, addr67, rs, 0, rm, sizeof rm,
                          &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, off); return 1; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", (op < 0x86) ? "test" : "xchg");
        if (op < 0x86 || ((d[p] >> 6) & 3) != 3) snprintf(o->operands, sizeof o->operands, "%s, %s", rm, reg_name(regf, rs, rex != 0));
        else snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(regf, rs, rex != 0), rm);
        goto done;
    }
    if (op >= 0x88 && op <= 0x8B) { /* mov */
        int rs = (op & 1) ? opsz : 1;
        L = x86_len_modrm(d, len, off, p, rex, addr67, rs, 0, rm, sizeof rm,
                          &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, off); return 1; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "mov");
        if (op < 0x8A) snprintf(o->operands, sizeof o->operands, "%s, %s", rm, reg_name(regf, rs, rex != 0));
        else snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(regf, rs, rex != 0), rm);
        goto done;
    }
    if (op == 0x8D) { /* lea */
        L = x86_len_modrm(d, len, off, p, rex, addr67, opsz, 0, rm, sizeof rm,
                          &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, off); return 1; }
        if (((d[p] >> 6) & 3) == 3) { /* LEA reg,reg is #UD */
            o->len = L; o->valid = false;
            snprintf(o->mnemonic, sizeof o->mnemonic, "db");
            db_bytes(o, d, L, off);
            set_text(o);
            return L;
        }
        snprintf(o->mnemonic, sizeof o->mnemonic, "lea");
        snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(regf, opsz, rex != 0), rm);
        goto done;
    }
    if (op == 0x8C || op == 0x8E) { /* mov seg, rm */
        static const char *const SR[8] = { "es","cs","ss","ds","fs","gs","?","?" };
        L = x86_len_modrm(d, len, off, p, rex, addr67, opsz, 0, rm, sizeof rm,
                          &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, off); return 1; }
        if ((regf & 7) > 5) {
            snprintf(o->mnemonic, sizeof o->mnemonic, "db");
            snprintf(o->operands, sizeof o->operands, "%s", rm);
            o->valid = false;
        } else {
            snprintf(o->mnemonic, sizeof o->mnemonic, "mov");
            if (op == 0x8C) snprintf(o->operands, sizeof o->operands, "%s, %s", rm, SR[regf & 7]);
            else snprintf(o->operands, sizeof o->operands, "%s, %s", SR[regf & 7], rm);
        }
        goto done;
    }
    if (op == 0x8F) { /* pop rm (group 1A) */
        mc = parse_modrm(d, len, p, rex, addr67, ((rex & 8) || !op66) ? 8 : 2, rm, sizeof rm, &regf, &rip_disp, &has_rip);
        if (mc < 0) { fallback_db(o, d, len, off); return 1; }
        L = (int)(p + (size_t)mc - off);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", (regf & 7) == 0 ? "pop" : "db");
        snprintf(o->operands, sizeof o->operands, "%s", rm);
        if ((regf & 7) != 0) o->valid = false;
        goto done;
    }
    if (op >= 0x90 && op <= 0x97) { /* nop / xchg r8 */
        int r = (op & 7) | ((rex & 1) ? 8 : 0);
        L = (int)(p - off);
        if (op == 0x90 && !r && !(rex & 8) && f3) snprintf(o->mnemonic, sizeof o->mnemonic, "pause");
        else if (op == 0x90 && !r && (!(rex & 8) || !f3)) snprintf(o->mnemonic, sizeof o->mnemonic, "nop");
        else {
            snprintf(o->mnemonic, sizeof o->mnemonic, "xchg");
            snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(0, opsz, rex != 0), reg_name(r, opsz, rex != 0));
        }
        goto done;
    }
    if (op == 0x98 || op == 0x99) { /* sign extend accumulator */
        L = (int)(p - off);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s",
                 op == 0x98 ? ((rex & 8) ? "cdqe" : (op66 ? "cbw" : "cwde"))
                            : ((rex & 8) ? "cqo" : (op66 ? "cwd" : "cdq")));
        goto done;
    }
    if (op == 0x9B) { L = (int)(p - off); snprintf(o->mnemonic, sizeof o->mnemonic, "wait"); goto done; }
    if (op == 0x9E || op == 0x9F) { L = (int)(p - off); snprintf(o->mnemonic, sizeof o->mnemonic, "%s", op == 0x9E ? "sahf" : "lahf"); goto done; }
    if (op == 0x9C || op == 0x9D) {
        L = (int)(p - off);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", (op66 && !(rex & 8)) ? (op == 0x9C ? "pushf" : "popf") : (op == 0x9C ? "pushfq" : "popfq"));
        goto done;
    }
    if (op >= 0xA0 && op <= 0xA3) { /* mov moffs */
        int asz = addr67 ? 4 : 8;
        uint64_t mo;
        if (p + (size_t)asz > len) { fallback_db(o, d, len, off); return 1; }
        mo = (asz == 8) ? (uint64_t)rd_le(d, len, p, 4) | ((uint64_t)rd_le(d, len, p + 4, 4) << 32)
                        : (uint64_t)rd_le(d, len, p, 4);
        L = (int)(p + (size_t)asz - off);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", asz == 8 ? "movabs" : "mov");
        fmt_hex(ib, sizeof ib, mo);
        { const char *sg = x86_seg == 0x64 ? "fs:" : x86_seg == 0x65 ? "gs:" : "";
          if (op == 0xA0) snprintf(o->operands, sizeof o->operands, "al, %s[%s]", sg, ib);
          else if (op == 0xA1) snprintf(o->operands, sizeof o->operands, "%s, %s[%s]", reg_name(0, opsz, rex != 0), sg, ib);
          else if (op == 0xA2) snprintf(o->operands, sizeof o->operands, "%s[%s], al", sg, ib);
          else snprintf(o->operands, sizeof o->operands, "%s[%s], %s", sg, ib, reg_name(0, opsz, rex != 0)); }
        goto done;
    }
    if (op >= 0x6C && op <= 0x6F) { /* ins/outs */
        const char *suf = (op & 1) ? ((op66 && !(rex & 8)) ? "w" : "d") : "b";
        const char *di = addr67 ? "edi" : "rdi";
        const char *si = addr67 ? "esi" : "rsi";
        L = (int)(p - off);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s%s", op <= 0x6D ? "ins" : "outs", suf);
        if (op <= 0x6D) snprintf(o->operands, sizeof o->operands, "es:[%s], dx", di);
        else snprintf(o->operands, sizeof o->operands, "dx, %s[%s]", x86_seg == 0x64 ? "fs:" : x86_seg == 0x65 ? "gs:" : "", si);
        goto done;
    }
    if ((op >= 0xA4 && op <= 0xA7) || (op >= 0xAA && op <= 0xAF)) { /* string ops */
        const char *stem = (op == 0xA4 || op == 0xA5) ? "movs" : (op <= 0xA7) ? "cmps"
                         : (op <= 0xAB) ? "stos" : (op <= 0xAD) ? "lods" : "scas";
        int ssz = (op & 1) ? ((rex & 8) ? 8 : (op66 ? 2 : 4)) : 1;
        const char *suf = ssz == 1 ? "b" : ssz == 2 ? "w" : ssz == 8 ? "q" : "d";
        const char *di = addr67 ? "edi" : "rdi";
        const char *si = addr67 ? "esi" : "rsi";
        const char *acc = reg_name(0, ssz, rex != 0);
        L = (int)(p - off);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s%s", stem, suf);
        { const char *sg = x86_seg == 0x64 ? "fs:" : x86_seg == 0x65 ? "gs:" : "";
          if (op <= 0xA5) snprintf(o->operands, sizeof o->operands, "es:[%s], %s[%s]", di, sg, si);
          else if (op <= 0xA7) snprintf(o->operands, sizeof o->operands, "%s[%s], es:[%s]", sg, si, di);
          else if (op <= 0xAB) snprintf(o->operands, sizeof o->operands, "es:[%s], %s", di, acc);
          else if (op <= 0xAD) snprintf(o->operands, sizeof o->operands, "%s, %s[%s]", acc, sg, si);
          else snprintf(o->operands, sizeof o->operands, "%s, es:[%s]", acc, di); }
        goto done;
    }
    if (op == 0xA8 || op == 0xA9) { /* test acc, imm */
        int isz = (op == 0xA8) ? 1 : ((op66 && !(rex & 8)) ? 2 : 4);
        if (p + (size_t)isz > len) { fallback_db(o, d, len, off); return 1; }
        imm = rd_le(d, len, p, isz);
        L = (int)(p + (size_t)isz - off);
        snprintf(o->mnemonic, sizeof o->mnemonic, "test");
        if (op == 0xA8) { fmt_simm(ib, sizeof ib, (int64_t)(int8_t)imm); snprintf(o->operands, sizeof o->operands, "al, %s", ib); }
        else {
            if (isz == 4 && (rex & 8)) fmt_simm(ib, sizeof ib, (int64_t)(int32_t)imm); else fmt_hex(ib, sizeof ib, imm);
            snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(0, opsz, rex != 0), ib);
        }
        goto done;
    }
    if (op >= 0xB0 && op <= 0xB7) { /* mov r8, imm8 */
        int r = (op & 7) | ((rex & 1) ? 8 : 0);
        if (p + 1 > len) { fallback_db(o, d, len, off); return 1; }
        L = (int)(p + 1 - off);
        snprintf(o->mnemonic, sizeof o->mnemonic, "mov");
        fmt_simm(ib, sizeof ib, (int64_t)(int8_t)d[p]);
        snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(r, 1, rex != 0), ib);
        goto done;
    }
    if (op >= 0xB8 && op <= 0xBF) { /* mov reg, imm32/64 */
        int r = (op & 7) | ((rex & 1) ? 8 : 0);
        int isz = (rex & 8) ? 8 : (op66 ? 2 : 4);
        uint64_t v;
        if (p + (size_t)isz > len) { fallback_db(o, d, len, off); return 1; }
        v = (isz == 8) ? (uint64_t)rd_le(d, len, p, 4) | ((uint64_t)rd_le(d, len, p + 4, 4) << 32)
                       : (uint64_t)rd_le(d, len, p, isz == 2 ? 2 : 4);
        L = (int)(p + (size_t)isz - off);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", (rex & 8) ? "movabs" : "mov");
        fmt_hex(ib, sizeof ib, v);
        snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(r, opsz, rex != 0), ib);
        goto done;
    }
    if (op == 0xC0 || op == 0xC1) { /* shift by imm8 */
        int rs = (op == 0xC0) ? 1 : opsz;
        L = x86_len_modrm(d, len, off, p, rex, addr67, rs, 1, rm, sizeof rm,
                          &regf, &rip_disp, &has_rip, &imm);
        if (L < 0) { fallback_db(o, d, len, off); return 1; }
        if ((regf & 7) == 6) { /* /6 SAL is #UD alias space in 64-bit mode */
            o->len = L; o->valid = false;
            snprintf(o->mnemonic, sizeof o->mnemonic, "db");
            db_bytes(o, d, L, off);
            set_text(o);
            return L;
        }
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", SHIFT[regf & 7]);
        fmt_hex(ib, sizeof ib, imm);
        snprintf(o->operands, sizeof o->operands, "%s, %s", rm, ib);
        goto done;
    }
    if (op == 0xC2 || op == 0xC3) { /* ret */
        L = (int)(p - off);
        snprintf(o->mnemonic, sizeof o->mnemonic, "ret");
        o->is_branch = true;
        if (op == 0xC2) {
            if (p + 2 > len) { fallback_db(o, d, len, off); return 1; }
            imm = rd_le(d, len, p, 2);
            L = (int)(p + 2 - off);
            fmt_simm(ib, sizeof ib, (int64_t)(int16_t)imm);
            snprintf(o->operands, sizeof o->operands, "%s", ib);
        }
        goto done;
    }
    if (op == 0xC6 || op == 0xC7) { /* mov rm, imm */
        int isz = (op == 0xC6) ? 1 : ((op66 && !(rex & 8)) ? 2 : 4);
        int rs = (op == 0xC6) ? 1 : opsz;
        if (p < len && d[p] == 0xF8) { /* xabort imm8 / xbegin rel (TSX) */
            if (op == 0xC6) {
                if (p + 2 > len) { fallback_db(o, d, len, off); return 1; }
                L = (int)(p + 2 - off);
                snprintf(o->mnemonic, sizeof o->mnemonic, "xabort");
                fmt_simm(ib, sizeof ib, (int64_t)(int8_t)d[p + 1]);
                snprintf(o->operands, sizeof o->operands, "%s", ib);
                goto done;
            }
            if (p + 1 + (size_t)isz > len) { fallback_db(o, d, len, off); return 1; }
            L = (int)(p + 1 + (size_t)isz - off);
            snprintf(o->mnemonic, sizeof o->mnemonic, "xbegin");
            { int64_t rel = isz == 2 ? (int64_t)(int16_t)rd_le(d, len, p + 1, 2) : (int64_t)(int32_t)rd_le(d, len, p + 1, 4);
              fmt_hex(ib, sizeof ib, va + (uint64_t)L + (uint64_t)rel);
              snprintf(o->operands, sizeof o->operands, "%s", ib);
              o->is_branch = true; o->has_target = true;
              o->target = va + (uint64_t)L + (uint64_t)rel; }
            goto done;
        }
        int bad = (p < len) && (((d[p] >> 3) & 7) != 0); /* /1-/7 invalid: no imm consumed */
        L = x86_len_modrm(d, len, off, p, rex, addr67, rs, bad ? 0 : isz, rm, sizeof rm,
                          &regf, &rip_disp, &has_rip, &imm);
        if (L < 0) { fallback_db(o, d, len, off); return 1; }
        if (bad) {
            o->len = L; o->valid = false;
            snprintf(o->mnemonic, sizeof o->mnemonic, "db");
            db_bytes(o, d, L, off);
            set_text(o);
            return L;
        }
        snprintf(o->mnemonic, sizeof o->mnemonic, "mov");
        if (isz == 1) fmt_simm(ib, sizeof ib, (int64_t)(int8_t)imm);
        else if (isz == 4 && (rex & 8)) fmt_simm(ib, sizeof ib, (int64_t)(int32_t)imm);
        else fmt_hex(ib, sizeof ib, imm);
        snprintf(o->operands, sizeof o->operands, "%s, %s", rm, ib);
        goto done;
    }
    if (op == 0xC8) { /* enter imm16, imm8 */
        uint32_t frame;
        if (p + 3 > len) { fallback_db(o, d, len, off); return 1; }
        frame = rd_le(d, len, p, 2);
        L = (int)(p + 3 - off);
        snprintf(o->mnemonic, sizeof o->mnemonic, "enter");
        { char ib2[32]; fmt_simm(ib, sizeof ib, (int64_t)(int16_t)frame); fmt_simm(ib2, sizeof ib2, (int64_t)(int8_t)d[p + 2]);
          snprintf(o->operands, sizeof o->operands, "%s, %s", ib, ib2); }
        goto done;
    }
    if (op == 0xCA || op == 0xCB) { /* retf */
        L = (int)(p - off);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", (rex & 8) ? "retfq" : "retf");
        o->is_branch = true;
        if (op == 0xCA) {
            if (p + 2 > len) { fallback_db(o, d, len, off); return 1; }
            L = (int)(p + 2 - off);
            fmt_simm(ib, sizeof ib, (int64_t)(int16_t)rd_le(d, len, p, 2));
            snprintf(o->operands, sizeof o->operands, "%s", ib);
        }
        goto done;
    }
    if (op == 0xC9) { L = (int)(p - off); snprintf(o->mnemonic, sizeof o->mnemonic, "leave"); goto done; }
    if (op == 0xCC) { L = (int)(p - off); snprintf(o->mnemonic, sizeof o->mnemonic, "int3"); o->is_branch = true; goto done; }
    if (op == 0xCD) {
        if (p + 1 > len) { fallback_db(o, d, len, off); return 1; }
        L = (int)(p + 1 - off);
        snprintf(o->mnemonic, sizeof o->mnemonic, "int");
        snprintf(o->operands, sizeof o->operands, "0x%x", d[p]);
        goto done;
    }
    if (op == 0xCF) { L = (int)(p - off); snprintf(o->mnemonic, sizeof o->mnemonic, "%s", (rex & 8) ? "iretq" : (op66 ? "iret" : "iretd")); o->is_branch = true; goto done; }
    if (op == 0xD7) { L = (int)(p - off); snprintf(o->mnemonic, sizeof o->mnemonic, "xlatb"); goto done; }
    if (op >= 0xD8 && op <= 0xDF) { /* x87 FPU */
        static const char *const X87MEM[8][8] = {
            { "fadd","fmul","fcom","fcomp","fsub","fsubr","fdiv","fdivr" },
            { "fld",NULL,"fst","fstp","fldenv","fldcw","fnstenv","fnstcw" },
            { "fiadd","fimul","ficom","ficomp","fisub","fisubr","fidiv","fidivr" },
            { "fild","fisttp","fist","fistp",NULL,"fld",NULL,"fstp" },
            { "fadd","fmul","fcom","fcomp","fsub","fsubr","fdiv","fdivr" },
            { "fld","fisttp","fst","fstp","frstor",NULL,"fnsave","fnstsw" },
            { "fiadd","fimul","ficom","ficomp","fisub","fisubr","fidiv","fidivr" },
            { "fild","fisttp","fist","fistp","fbld","fild","fbstp","fistp" }
        };
        static const char *const X87D9F[8] = { "fld1","fldl2t","fldl2e","fldpi","fldlg2","fldln2","fldz",NULL };
        static const char *const X87D9E[8] = { "f2xm1","fyl2x","fptan","fpatan","fxtract","fprem1","fdecstp","fincstp" };
        static const char *const X87D9F2[8] = { "fprem","fyl2xp1","fsqrt","fsincos","frndint","fscale","fsin","fcos" };
        const char *mn = NULL;
        int form = 0; /* 0 mem, 1 st,st(i) 2 st(i) 3 st(i),st 4 none 5 ax */
        mc = parse_modrm(d, len, p, rex, addr67, 4, rm, sizeof rm, &regf, &rip_disp, &has_rip);
        if (mc < 0) { fallback_db(o, d, len, off); return 1; }
        L = (int)(p + (size_t)mc - off);
        {
            int rg = regf & 7, sti = d[p] & 7, mod3 = ((d[p] >> 6) & 3) == 3;
            static const char *const AR[8] = { "fadd","fmul","fcom","fcomp","fsub","fsubr","fdiv","fdivr" };
            static const char *const CMOV[4] = { "fcmovb","fcmove","fcmovbe","fcmovu" };
            static const char *const CMOVN[4] = { "fcmovnb","fcmovne","fcmovnbe","fcmovnu" };
            if (!mod3) {
                mn = X87MEM[op - 0xD8][rg];
            } else if (op == 0xD8) {
                mn = AR[rg]; form = (rg == 2 || rg == 3) ? 2 : 1;
            } else if (op == 0xD9) {
                if (rg == 0) { mn = "fld"; form = 2; }
                else if (rg == 1) { mn = "fxch"; form = 2; }
                else if (rg == 2) { if (sti == 0) { mn = "fnop"; form = 4; } }
                else if (rg == 4) {
                    mn = sti == 0 ? "fchs" : sti == 1 ? "fabs" : sti == 4 ? "ftst" : sti == 5 ? "fxam" : NULL;
                    form = 4;
                } else if (rg == 5) { mn = X87D9F[sti]; form = 4; }
                else if (rg == 6) { mn = X87D9E[sti]; form = 4; }
                else if (rg == 7) { mn = X87D9F2[sti]; form = 4; }
            } else if (op == 0xDA) {
                if (rg <= 3) { mn = CMOV[rg]; form = 1; }
                else if (rg == 5 && sti == 1) { mn = "fucompp"; form = 4; }
            } else if (op == 0xDB) {
                if (rg <= 3) { mn = CMOVN[rg]; form = 1; }
                else if (rg == 4 && sti == 2) { mn = "fnclex"; form = 4; }
                else if (rg == 4 && sti == 3) { mn = "fninit"; form = 4; }
                else if (rg == 5) { mn = "fucomi"; form = 1; }
                else if (rg == 6) { mn = "fcomi"; form = 1; }
            } else if (op == 0xDC) {
                static const char *const T[8] = { "fadd","fmul",NULL,NULL,"fsubr","fsub","fdivr","fdiv" };
                mn = T[rg]; form = 3;
            } else if (op == 0xDD) {
                static const char *const T[8] = { "ffree",NULL,"fst","fstp","fucom","fucomp",NULL,NULL };
                mn = T[rg]; form = 2;
            } else if (op == 0xDE) {
                static const char *const T[8] = { "faddp","fmulp",NULL,NULL,"fsubrp","fsubp","fdivrp","fdivp" };
                if (rg == 3 && sti == 1) { mn = "fcompp"; form = 4; }
                else { mn = T[rg]; form = 3; }
            } else { /* DF */
                static const char *const T[8] = { "ffreep",NULL,NULL,NULL,NULL,"fucompi","fcompi",NULL };
                if (rg == 4 && sti == 0) { mn = "fnstsw"; form = 5; }
                else { mn = T[rg]; form = (rg >= 5) ? 1 : 2; }
            }
            if (!mn) {
                o->len = L; o->valid = false;
                snprintf(o->mnemonic, sizeof o->mnemonic, "db");
                db_bytes(o, d, L, off);
                set_text(o);
                return L;
            }
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
            if (form == 1) snprintf(o->operands, sizeof o->operands, "st, st(%d)", sti);
            else if (form == 2) snprintf(o->operands, sizeof o->operands, "st(%d)", sti);
            else if (form == 3) snprintf(o->operands, sizeof o->operands, "st(%d), st", sti);
            else if (form == 5) snprintf(o->operands, sizeof o->operands, "ax");
            else if (form == 0) snprintf(o->operands, sizeof o->operands, "%s", rm);
            goto done;
        }
    }
    if (op >= 0xD0 && op <= 0xD3) { /* shifts by 1/cl */
        int rs = (op & 1) ? opsz : 1;
        L = x86_len_modrm(d, len, off, p, rex, addr67, rs, 0, rm, sizeof rm,
                          &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, off); return 1; }
        if ((regf & 7) == 6) { /* /6 SAL is #UD alias space in 64-bit mode */
            o->len = L; o->valid = false;
            snprintf(o->mnemonic, sizeof o->mnemonic, "db");
            db_bytes(o, d, L, off);
            set_text(o);
            return L;
        }
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", SHIFT[regf & 7]);
        if (op >= 0xD2) snprintf(o->operands, sizeof o->operands, "%s, cl", rm);
        else snprintf(o->operands, sizeof o->operands, "%s", rm);
        goto done;
    }
    if (op >= 0xE0 && op <= 0xE3) { /* loop/jrcxz rel8 */
        static const char *const LOOPN[4] = { "loopne","loope","loop","jrcxz" };
        if (p + 1 > len) { fallback_db(o, d, len, off); return 1; }
        L = (int)(p + 1 - off);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", (op == 0xE3 && addr67) ? "jecxz" : LOOPN[op & 3]);
        fmt_hex(ib, sizeof ib, va + (uint64_t)L + (int64_t)(int8_t)d[p]);
        snprintf(o->operands, sizeof o->operands, "%s", ib);
        o->is_branch = true; o->has_target = true;
        o->target = va + (uint64_t)L + (int64_t)(int8_t)d[p];
        goto done;
    }
    if (op >= 0xE4 && op <= 0xE7) { /* in/out imm8 */
        if (p + 1 > len) { fallback_db(o, d, len, off); return 1; }
        L = (int)(p + 1 - off);
        if (op == 0xE4) { snprintf(o->mnemonic, sizeof o->mnemonic, "in"); snprintf(o->operands, sizeof o->operands, "al, 0x%x", d[p]); }
        else if (op == 0xE5) { snprintf(o->mnemonic, sizeof o->mnemonic, "in"); snprintf(o->operands, sizeof o->operands, "%s, 0x%x", reg_name(0, (op66 && !(rex & 8)) ? 2 : 4, rex != 0), d[p]); }
        else if (op == 0xE6) { snprintf(o->mnemonic, sizeof o->mnemonic, "out"); snprintf(o->operands, sizeof o->operands, "0x%x, al", d[p]); }
        else { snprintf(o->mnemonic, sizeof o->mnemonic, "out"); snprintf(o->operands, sizeof o->operands, "0x%x, %s", d[p], reg_name(0, (op66 && !(rex & 8)) ? 2 : 4, rex != 0)); }
        goto done;
    }
    if (op >= 0xEC && op <= 0xEF) { /* in/out dx */
        L = (int)(p - off);
        if (op == 0xEC) { snprintf(o->mnemonic, sizeof o->mnemonic, "in"); snprintf(o->operands, sizeof o->operands, "al, dx"); }
        else if (op == 0xED) { snprintf(o->mnemonic, sizeof o->mnemonic, "in"); snprintf(o->operands, sizeof o->operands, "%s, dx", reg_name(0, (op66 && !(rex & 8)) ? 2 : 4, rex != 0)); }
        else if (op == 0xEE) { snprintf(o->mnemonic, sizeof o->mnemonic, "out"); snprintf(o->operands, sizeof o->operands, "dx, al"); }
        else { snprintf(o->mnemonic, sizeof o->mnemonic, "out"); snprintf(o->operands, sizeof o->operands, "dx, %s", reg_name(0, (op66 && !(rex & 8)) ? 2 : 4, rex != 0)); }
        goto done;
    }
    if (op == 0xE8 || op == 0xE9) { /* call/jmp rel32 */
        int32_t rel;
        if (p + 4 > len) { fallback_db(o, d, len, off); return 1; }
        rel = (int32_t)rd_le(d, len, p, 4);
        L = (int)(p + 4 - off);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", op == 0xE8 ? "call" : "jmp");
        fmt_hex(ib, sizeof ib, va + (uint64_t)L + (int64_t)rel);
        snprintf(o->operands, sizeof o->operands, "%s", ib);
        o->is_branch = true; o->is_call = (op == 0xE8);
        o->has_target = true;
        o->target = va + (uint64_t)L + (int64_t)rel;
        goto done;
    }
    if (op == 0xEB) { /* jmp rel8 */
        if (p + 1 > len) { fallback_db(o, d, len, off); return 1; }
        L = (int)(p + 1 - off);
        snprintf(o->mnemonic, sizeof o->mnemonic, "jmp");
        fmt_hex(ib, sizeof ib, va + (uint64_t)L + (int64_t)(int8_t)d[p]);
        snprintf(o->operands, sizeof o->operands, "%s", ib);
        o->is_branch = true; o->has_target = true;
        o->target = va + (uint64_t)L + (int64_t)(int8_t)d[p];
        goto done;
    }
    if (op == 0xF1) { fallback_db(o, d, len, off); return 1; } /* int1: invalid in 64-bit mode */
    if (op == 0xF4) { L = (int)(p - off); snprintf(o->mnemonic, sizeof o->mnemonic, "hlt"); o->is_branch = true; goto done; }
    if (op == 0xF5) { L = (int)(p - off); snprintf(o->mnemonic, sizeof o->mnemonic, "cmc"); goto done; }
    if (op == 0xF6 || op == 0xF7) { /* group 3 */
        static const char *const G3[8] = { "test","test","not","neg","mul","imul","div","idiv" };
        int isbyte = (op == 0xF6);
        int isz; /* resolved after the modrm peek below */
        int rs = isbyte ? 1 : opsz;
        mc = parse_modrm(d, len, p, rex, addr67, rs, rm, sizeof rm, &regf, &rip_disp, &has_rip);
        if (mc < 0) { fallback_db(o, d, len, off); return 1; }
        isz = ((regf & 7) < 2) ? (isbyte ? 1 : ((op66 && !(rex & 8)) ? 2 : 4)) : 0;
        if (p + (size_t)mc + (size_t)isz > len) { fallback_db(o, d, len, off); return 1; }
        imm = isz ? rd_le(d, len, p + (size_t)mc, isz) : 0;
        L = (int)(p + (size_t)mc + (size_t)isz - off);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", G3[regf & 7]);
        if ((regf & 7) < 2) {
            if (isbyte) fmt_simm(ib, sizeof ib, (int64_t)(int8_t)imm);
            else if (isz == 4 && (rex & 8)) fmt_simm(ib, sizeof ib, (int64_t)(int32_t)imm);
            else fmt_hex(ib, sizeof ib, imm);
            snprintf(o->operands, sizeof o->operands, "%s, %s", rm, ib);
        } else
            snprintf(o->operands, sizeof o->operands, "%s", rm);
        goto done;
    }
    if (op >= 0xF8 && op <= 0xFD) {
        static const char *const FL[6] = { "clc","stc","cli","sti","cld","std" };
        L = (int)(p - off);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", FL[op - 0xF8]);
        goto done;
    }
    if (op == 0xFE || op == 0xFF) { /* group 4/5 */
        static const char *const G5[8] = { "inc","dec","call","call","jmp","jmp","push","db" };
        int rs = (op == 0xFE) ? 1 : opsz;
        if (op == 0xFF && p < len) { /* near call/jmp reg is r/m64 always (66h ignored); push honors 66h, else r/m64 */
            int sub = (d[p] >> 3) & 7;
            if (sub == 2 || sub == 4) rs = 8;
            else if (sub == 6) rs = opsz == 2 ? 2 : 8;
        }
        mc = parse_modrm(d, len, p, rex, addr67, rs, rm, sizeof rm, &regf, &rip_disp, &has_rip);
        if (mc < 0) { fallback_db(o, d, len, off); return 1; }
        L = (int)(p + (size_t)mc - off);
        if (op == 0xFE) snprintf(o->mnemonic, sizeof o->mnemonic, "%s", (regf & 7) == 0 ? "inc" : (regf & 7) == 1 ? "dec" : "db");
        else snprintf(o->mnemonic, sizeof o->mnemonic, "%s", G5[regf & 7]);
        if (op == 0xFF && opsz != 4 && ((regf & 7) == 3 || (regf & 7) == 5)) snprintf(o->mnemonic, sizeof o->mnemonic, "%s", (regf & 7) == 3 ? "lcall" : "ljmp");
        snprintf(o->operands, sizeof o->operands, "%s", rm);
        if ((regf & 7) == 7 || (op == 0xFE && (regf & 7) > 1) ||
            (op == 0xFF && ((regf & 7) == 3 || (regf & 7) == 5) && ((d[p] >> 6) & 3) == 3)) {
            o->valid = false; /* far call/jmp /3,/5 need memory operand in 64-bit mode */
            if (op == 0xFF && ((regf & 7) == 3 || (regf & 7) == 5))
                snprintf(o->mnemonic, sizeof o->mnemonic, "db");
        }
        if (op == 0xFF && ((regf & 7) == 2 || (regf & 7) == 3)) { o->is_branch = true; o->is_call = true; }
        if (op == 0xFF && ((regf & 7) == 4 || (regf & 7) == 5)) o->is_branch = true;
        goto done;
    }
    if (op == 0xC4 || op == 0xC5) { /* VEX prefix: AVX formatting for common forms */
        size_t q = p;
        int map = 1, isz = 0, opc, pp = 0, vL = 0, vW = 0, vR = 0, vX = 1, vB = 1, vvvv = 15;
        uint8_t opcode;
        if (op == 0xC5) {
            uint8_t b2;
            if (q >= len) { fallback_db(o, d, len, off); return 1; }
            b2 = d[q++]; /* R vvvv L pp */
            vR = (b2 >> 7) & 1; vvvv = (b2 >> 3) & 15; vL = (b2 >> 2) & 1; pp = b2 & 3;
            vX = 1; vB = 1; /* 2-byte VEX has no X/B fields: absent = inverted-present (no extension) */
        } else {
            uint8_t p0, p1;
            if (q + 1 >= len) { fallback_db(o, d, len, off); return 1; }
            p0 = d[q]; p1 = d[q + 1]; q += 2;
            map = p0 & 0x1F;
            vR = (p0 >> 7) & 1; vX = (p0 >> 6) & 1; vB = (p0 >> 5) & 1;
            vW = (p1 >> 7) & 1; vvvv = (p1 >> 3) & 15; vL = (p1 >> 2) & 1; pp = p1 & 3;
        }
        (void)pp; (void)vL; (void)vW; (void)vR; (void)vX; (void)vB; (void)vvvv; /* fields parsed; AVX formatting in progress */
        if (q >= len) { fallback_db(o, d, len, off); return 1; }
        opcode = d[q++];
        opc = opcode;
        size_t opc_end = q; /* rejection length stops here (reference decoder consumes prefix+opcode only) */
        if (map == 1 && opc == 0x77 && (pp != 0 || vvvv != 15)) { /* pp!=0 / vvvv!=15 vzero* is #UD */
            L = (int)(q - off);
            o->len = L; o->valid = false;
            snprintf(o->mnemonic, sizeof o->mnemonic, "db");
            db_bytes(o, d, L, off);
            set_text(o);
            return L;
        }
        if (map == 1 && opc == 0x77) { /* vzeroupper/vzeroall: no modrm, full valid instruction */
            /* Intel SDM: the L bit selects 128 (upper) vs 256 (all);
               2-byte VEX carries L in P bit 2, 3-byte VEX in P1 bit 2 */
            int is256 = op == 0xC5 ? ((d[off + 1] >> 2) & 1) : ((d[off + 2] >> 2) & 1);
            L = (int)(q - off);
            o->len = L; o->valid = true;
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", is256 ? "vzeroall" : "vzeroupper");
            set_text(o);
            return L;
        }
        if (map == 3) isz = 1; /* VEX.0F3A ops all take imm8 */
        else if (map == 1 && (opc == 0x0C || opc == 0x0D || opc == 0x0E || opc == 0x0F ||
                 (opc >= 0x70 && opc <= 0x73) || opc == 0xC2 || opc == 0xC4 ||
                 opc == 0xC5 || opc == 0xC6)) isz = 1;
        {
            static const char *const FPS4[4] = { "ps","pd","ss","sd" };
            static const char *const VINT[256] = {
                [0x60]="punpcklbw",[0x61]="punpcklwd",[0x62]="punpckldq",[0x63]="packsswb",
                [0x64]="pcmpgtb",[0x65]="pcmpgtw",[0x66]="pcmpgtd",[0x67]="packuswb",
                [0x68]="punpckhbw",[0x69]="punpckhwd",[0x6A]="punpckhdq",[0x6B]="packssdw",
                [0x6C]="punpcklqdq",[0x6D]="punpckhqdq",
                [0x74]="pcmpeqb",[0x75]="pcmpeqw",[0x76]="pcmpeqd",
                [0xD1]="psrlw",[0xD2]="psrld",[0xD3]="psrlq",[0xD4]="paddq",[0xD5]="pmullw",
                [0xD8]="psubusb",[0xD9]="psubusw",[0xDA]="pminub",[0xDB]="pand",
                [0xDC]="paddusb",[0xDD]="paddusw",[0xDE]="pmaxub",[0xDF]="pandn",
                [0xE0]="pavgb",[0xE1]="psraw",[0xE2]="psrad",[0xE3]="pavgw",
                [0xE4]="pmulhuw",[0xE5]="pmulhw",[0xE8]="psubsb",[0xE9]="psubsw",
                [0xEA]="pminsw",[0xEB]="por",[0xEC]="paddsb",[0xED]="paddsw",
                [0xEE]="pmaxsw",[0xEF]="pxor",[0xF1]="psllw",[0xF2]="pslld",
                [0xF3]="psllq",[0xF4]="pmuludq",[0xF5]="pmaddwd",[0xF6]="psadbw",
                [0xF8]="psubb",[0xF9]="psubw",[0xFA]="psubd",[0xFB]="psubq",
                [0xFC]="paddb",[0xFD]="paddw",[0xFE]="paddd"
            };
            char mnb[24], xr[16], sr[16];
            const char *mn = NULL;
            int fail_full = 0; /* gate class whose rejection consumes the full ModRM (reference-decoder behavior) */
            int form = 0, rsz = 4, mod3 = (q < len && ((d[q] >> 6) & 3) == 3), reg3 = (q < len) ? (d[q] >> 3) & 7 : 0;
            int synth = 0x40 | (vW ? 8 : 0) | (vR ? 0 : 4) | (vX ? 0 : 2) | (vB ? 0 : 1);
            if (map == 1) {
                if (opc == 0x10 || opc == 0x11) {
                    static const char *const T[4] = { "vmovups","vmovupd","vmovss","vmovsd" };
                    mn = T[pp];
                    if (pp >= 2 && mod3) form = (opc == 0x11) ? 14 : 2; /* scalar merge */
                    else form = (opc == 0x11) ? 1 : 0;
                } else if (opc == 0x12) {
                    mn = pp == 2 ? "vmovsldup" : pp == 3 ? "vmovddup"
                       : vL ? NULL : pp == 1 ? (mod3 ? NULL : "vmovlpd")
                       : mod3 ? "vmovhlps" : "vmovlps";
                    form = pp <= 1 ? 2 : 0;
                } else if (opc == 0x13) { mn = (mod3 || pp >= 2 || vL) ? NULL : pp == 1 ? "vmovlpd" : "vmovlps"; form = 1; }
                else if (opc == 0x14) { mn = pp == 0 ? "vunpcklps" : pp == 1 ? "vunpcklpd" : NULL; form = 2; }
                else if (opc == 0x15) { mn = pp == 0 ? "vunpckhps" : pp == 1 ? "vunpckhpd" : NULL; form = 2; }
                else if (opc == 0x16) { mn = pp == 2 ? "vmovshdup" : pp == 3 ? NULL
                       : vL ? NULL : pp == 1 ? (mod3 ? NULL : "vmovhpd") : mod3 ? "vmovlhps" : "vmovhps"; form = pp <= 1 ? 2 : 0; }
                else if (opc == 0x17) { mn = (mod3 || pp >= 2 || vL) ? NULL : pp == 1 ? "vmovhpd" : "vmovhps"; form = 1; }
                else if (opc == 0x28 || opc == 0x29) { mn = pp == 0 ? "vmovaps" : pp == 1 ? "vmovapd" : NULL; form = (opc == 0x29) ? 1 : 0; }
                else if (opc == 0x2A) {
                    if (pp == 2) { mn = "vcvtsi2ss"; form = 7; rsz = vW ? 8 : 4; }
                    else if (pp == 3) { mn = "vcvtsi2sd"; form = 7; rsz = vW ? 8 : 4; }
                } else if (opc == 0x2B) {
                    mn = (mod3 || pp >= 2) ? NULL : pp == 0 ? "vmovntps" : "vmovntpd"; form = 1;
                } else if (opc == 0x50) { mn = mod3 && pp == 0 ? "vmovmskps" : mod3 && pp == 1 ? "vmovmskpd" : NULL; form = 5; }
                else if (opc == 0x2C) { mn = pp == 2 ? "vcvttss2si" : pp == 3 ? "vcvttsd2si" : NULL; form = 5; }
                else if (opc == 0x2D) { mn = pp == 2 ? "vcvtss2si" : pp == 3 ? "vcvtsd2si" : NULL; form = 5; }
                else if (opc == 0x2E) mn = pp == 0 ? "vucomiss" : pp == 1 ? "vucomisd" : NULL;
                else if (opc == 0x2F) mn = pp == 0 ? "vcomiss" : pp == 1 ? "vcomisd" : NULL;
                else if (opc == 0x51) { snprintf(mnb, sizeof mnb, "vsqrt%s", FPS4[pp]); mn = mnb; form = pp >= 2 ? 2 : 0; }
                else if (opc == 0x52) { mn = pp == 0 ? "vrsqrtps" : pp == 2 ? "vrsqrtss" : NULL; form = pp == 2 ? 2 : 0; }
                else if (opc == 0x53) { mn = pp == 0 ? "vrcpps" : pp == 2 ? "vrcpss" : NULL; form = pp == 2 ? 2 : 0; }
                else if (opc >= 0x54 && opc <= 0x57) {
                    const char *stem = opc == 0x54 ? "vand" : opc == 0x55 ? "vandn" : opc == 0x56 ? "vor" : "vxor";
                    if (pp <= 1) { snprintf(mnb, sizeof mnb, "%s%s", stem, pp == 1 ? "pd" : "ps"); mn = mnb; }
                    form = 2;
                } else if (opc == 0x58 || opc == 0x59 || opc == 0x5C || opc == 0x5D || opc == 0x5E || opc == 0x5F) {
                    const char *stem = opc == 0x58 ? "vadd" : opc == 0x59 ? "vmul" : opc == 0x5C ? "vsub"
                                     : opc == 0x5D ? "vmin" : opc == 0x5E ? "vdiv" : "vmax";
                    snprintf(mnb, sizeof mnb, "%s%s", stem, FPS4[pp]); mn = mnb; form = 2;
                } else if (opc == 0x5A) { mn = pp == 0 ? "vcvtps2pd" : pp == 1 ? "vcvtpd2ps" : pp == 2 ? "vcvtss2sd" : "vcvtsd2ss"; form = pp >= 2 ? 2 : 0; }
                else if (opc == 0x5B) mn = pp == 0 ? "vcvtdq2ps" : pp == 1 ? "vcvtps2dq" : pp == 2 ? "vcvttps2dq" : NULL;
                else if (opc == 0x6F) mn = pp == 1 ? "vmovdqa" : pp == 2 ? "vmovdqu" : NULL;
                else if (opc == 0x7F) { mn = pp == 1 ? "vmovdqa" : pp == 2 ? "vmovdqu" : NULL; form = 1; }
                else if (opc == 0x6E) { if (pp == 1 && !vL) { mn = vW ? "vmovq" : "vmovd"; rsz = vW ? 8 : 4; } }
                else if (opc == 0x7E) {
                    if (pp == 1 && !vL) { mn = vW ? "vmovq" : "vmovd"; form = 9; rsz = vW ? 8 : 4; }
                    else if (pp == 2 && !vL) mn = "vmovq";
                } else if (opc == 0x70) {
                    mn = pp == 1 ? "vpshufd" : pp == 2 ? "vpshufhw" : pp == 3 ? "vpshuflw" : NULL; form = 4;
                } else if (opc == 0x71 || opc == 0x72) {
                    const char *stem = reg3 == 2 ? (opc == 0x71 ? "vpsrl" : "vpsrld") : NULL;
                    if (opc == 0x71) stem = reg3 == 2 ? "vpsrlw" : reg3 == 4 ? "vpsraw" : reg3 == 6 ? "vpsllw" : NULL;
                    else stem = reg3 == 2 ? "vpsrld" : reg3 == 4 ? "vpsrad" : reg3 == 6 ? "vpslld" : NULL;
                    if (stem && mod3) { mn = stem; form = 13; }
                } else if (opc == 0x73) {
                    const char *m73 = reg3 == 2 ? "vpsrlq" : reg3 == 3 ? "vpsrldq" : reg3 == 6 ? "vpsllq" : reg3 == 7 ? "vpslldq" : NULL;
                    if (m73 && mod3 && !((reg3 == 3 || reg3 == 7) && pp != 1)) { mn = m73; form = 13; }
                } else if (opc == 0x7C) { mn = pp == 1 ? "vhaddpd" : pp == 3 ? "vhaddps" : NULL; form = 2; }
                else if (opc == 0x7D) { mn = pp == 1 ? "vhsubpd" : pp == 3 ? "vhsubps" : NULL; form = 2; }
                else if (opc == 0xC2) { snprintf(mnb, sizeof mnb, "vcmp%s", FPS4[pp]); mn = mnb; form = 3; }
                else if (opc == 0xC4) { if (pp == 1 && !vL) { mn = "vpinsrw"; form = 3; rsz = 4; } }
                else if (opc == 0xC5) { if (mod3 && pp == 1 && !vL) { mn = "vpextrw"; form = 6; } }
                else if (opc == 0xC6) { mn = pp == 0 ? "vshufps" : pp == 1 ? "vshufpd" : NULL; form = 3; }
                else if (opc == 0xD6) { if (pp == 1 && !vL) { mn = "vmovq"; form = 1; } }
                else if (opc == 0xE6) mn = pp == 1 ? "vcvttpd2dq" : pp == 2 ? "vcvtdq2pd" : pp == 3 ? "vcvtpd2dq" : NULL;
                else if (opc == 0xE7) { if (pp == 1 && !mod3) { mn = "vmovntdq"; form = 1; } }
                else if (opc == 0xD7) { if (pp == 1 && mod3) { mn = "vpmovmskb"; form = 5; } }
                else if (opc == 0xD0) { mn = pp == 1 ? "vaddsubpd" : pp == 3 ? "vaddsubps" : NULL; form = 2; }
                else if (opc == 0xF0) { mn = (pp == 3 && !mod3) ? "vlddqu" : NULL; }
                else if (opc == 0xF7) { if (pp == 1 && mod3 && !vL) { mn = "vmaskmovdqu"; } }
                else if (opc >= 0x90 && opc <= 0x93 && !vL) { /* kmov*: k<->mem/GP */
                    const char *suf = NULL;
                    if (opc <= 0x91) suf = pp == 0 ? (vW ? "q" : "w") : pp == 1 ? (vW ? "d" : "b") : NULL;
                    else suf = !vW && pp == 0 ? "w" : !vW && pp == 1 ? "b" : !vW && pp == 3 ? "d" : vW && pp == 3 ? "q" : NULL;
                    if (suf && (opc == 0x92 || opc == 0x93 ? mod3 : (opc == 0x90 || !mod3))) {
                        snprintf(mnb, sizeof mnb, "kmov%s", suf); mn = mnb;
                        form = opc == 0x90 ? 24 : opc == 0x91 ? 25 : opc == 0x92 ? 26 : 27;
                        rsz = suf[0] == 'b' ? 1 : suf[0] == 'w' ? 2 : suf[0] == 'd' ? 4 : 8;
                        if (opc >= 0x92 && suf[0] != 'q') rsz = 4;
                    }
                }
                else if (opc == 0x41 || opc == 0x42 || opc == 0x44 || opc == 0x45 || opc == 0x46 || opc == 0x47 ||
                         opc == 0x4A || opc == 0x4B || opc == 0x98 || opc == 0x99) {
                    const char *stem = opc == 0x41 ? "kand" : opc == 0x42 ? "kandn" : opc == 0x44 ? "knot"
                        : opc == 0x45 ? "kor" : opc == 0x47 ? "kxor" : opc == 0x46 ? "kxnor" : opc == 0x4A ? "kadd"
                        : opc == 0x98 ? "kortest" : "ktest";
                    int needL = opc == 0x41 || opc == 0x42 || opc == 0x45 || opc == 0x46 || opc == 0x47 || opc == 0x4A || opc == 0x4B;
                    if (mod3 && pp <= 1 && vR && (needL ? (vL && vvvv >= 8) : (!vL && vvvv == 15))) {
                        char suf = vW ? (pp ? 'd' : 'q') : (pp ? 'b' : 'w');
                        if (opc == 0x4B) {
                            if (vW && pp) suf = 0;
                            else snprintf(mnb, sizeof mnb, "kunpck%s", suf == 'b' ? "bw" : suf == 'w' ? "wd" : "dq");
                        } else snprintf(mnb, sizeof mnb, "%s%c", stem, suf);
                        if (suf) { mn = mnb; form = (opc == 0x44 || opc == 0x98 || opc == 0x99) ? 21 : 20; }
                    } else if (pp <= 1 && (needL ? vL : !vL)) {
                        fail_full = 1; /* k-op (pp,L) key matched; mod3/R/vvvv constraint fails after ModRM in reference decoder */
                    }
                }
                else if (pp == 1 && VINT[opc]) { snprintf(mnb, sizeof mnb, "v%s", VINT[opc]); mn = mnb; form = 2; }
            } else if (map == 2) {
                if (vR && vX && vB && !vL && mod3 &&
                    (opc == 0x48 || opc == 0x49 || opc == 0x5C || opc == 0x5E || opc == 0x5F || opc == 0x6B || opc == 0x6C)) {
                    /* AMX tmm ops: operands are tmm regs (dest=reg, srcs=rm and ~vvvv) */
                    const char *an = NULL; int af = 33;
                    if (!vW && opc == 0x48) an = pp == 0 ? "ttmmultf32ps" : pp == 1 ? "tmmultf32ps" : NULL;
                    else if (!vW && opc == 0x49 && pp == 3 && (d[q] & 7) == 0) { an = "tilezero"; af = 35; }
                    else if (!vW && opc == 0x49 && pp == 0 && d[q] == 0xC0) { an = "tilerelease"; af = 41; }
                    else if (!vW && opc == 0x5C) an = pp == 2 ? "tdpbf16ps" : pp == 3 ? "tdpfp16ps" : NULL;
                    else if (!vW && opc == 0x5E) an = pp == 0 ? "tdpbuud" : pp == 1 ? "tdpbusd" : pp == 2 ? "tdpbsud" : "tdpbssd";
                    else if (!vW && opc == 0x5F && pp == 2) { an = "ttransposed"; af = 34; }
                    else if (opc == 0x6B) {
                        if (pp == 0) an = "tconjtcmmimfp16ps"; /* W0/W1 */
                        else if (!vW && pp == 1) { an = "tconjtfp16"; af = 34; }
                        else if (!vW && pp == 2) an = "ttcmmrlfp16ps";
                        else if (!vW && pp == 3) an = "ttcmmimfp16ps";
                    } else if (opc == 0x6C) {
                        if (pp == 0) an = "tcmmrlfp16ps"; /* W0/W1 */
                        else if (!vW && pp == 1) an = "tcmmimfp16ps";
                        else if (!vW && pp == 2) an = "ttdpbf16ps";
                        else if (!vW && pp == 3) an = "ttdpfp16ps";
                    }
                    if (an && (af != 33 || (vvvv & 8))) { mn = an; form = af; }
                }
                else if (vR && !vL && !vW && vvvv == 15 && !mod3 && (opc == 0x49 || opc == 0x4A || opc == 0x4B)) {
                    /* AMX tile mem ops: R reserved-set, X/B are addressing bits */
                    if (opc == 0x49 && pp <= 1 && ((d[q] >> 3) & 7) == 0) { mn = pp == 0 ? "ldtilecfg" : "sttilecfg"; form = 40; }
                    else if ((d[q] & 7) == 4 && opc == 0x4A && pp == 3) { mn = "tileloaddrs"; form = 38; }
                    else if ((d[q] & 7) == 4 && opc == 0x4A && pp == 1) { mn = "tileloaddrst1"; form = 38; }
                    else if ((d[q] & 7) == 4 && opc == 0x4B && pp == 3) { mn = "tileloadd"; form = 38; }
                    else if ((d[q] & 7) == 4 && opc == 0x4B && pp == 1) { mn = "tileloaddt1"; form = 38; }
                    else if ((d[q] & 7) == 4 && opc == 0x4B && pp == 2) { mn = "tilestored"; form = 39; }
                }
                else if (!vL && opc == 0xF6 && pp == 3) { mn = "mulx"; form = 28; rsz = vW ? 8 : 4; }
                else if (!vL && opc == 0xF7) {
                    mn = pp == 0 ? "bextr" : pp == 1 ? "shlx" : pp == 2 ? "sarx" : "shrx";
                    form = 29; rsz = vW ? 8 : 4;
                }
                else if (!vL && opc == 0xF2 && pp == 0) { mn = "andn"; form = 28; rsz = vW ? 8 : 4; }
                else if (!vL && opc == 0xF3 && pp == 0 && ((d[q] >> 3) & 7) >= 1 && ((d[q] >> 3) & 7) <= 3) {
                    mn = ((d[q] >> 3) & 7) == 1 ? "blsr" : ((d[q] >> 3) & 7) == 2 ? "blsmsk" : "blsi";
                    form = 30; rsz = vW ? 8 : 4;
                }
                else if (!vL && opc == 0xF5 && pp != 1) {
                    mn = pp == 0 ? "bzhi" : pp == 2 ? "pext" : "pdep";
                    form = pp == 0 ? 29 : 28; rsz = vW ? 8 : 4;
                }
                else if (!vL && pp == 1 && opc >= 0xE0 && opc <= 0xEF && ((d[q] >> 6) & 3) != 3) { /* CMPccXADD mem */
                    static const char *const CCX[16] = {"o","no","b","ae","e","ne","be","a","s","ns","p","np","l","ge","le","g"};
                    snprintf(mnb, sizeof mnb, "cmp%sxadd", CCX[opc & 15]);
                    mn = mnb; form = 42; rsz = vW ? 8 : 4;
                }
                else if (!vW && opc == 0xDA && (pp >= 2 || !vL)) { /* SM3/SM4 VEX forms */
                    static const char *const SMN[4] = {"vsm3msg1", "vsm3msg2", "vsm4key4", "vsm4rnds4"};
                    mn = SMN[pp]; form = 2;
                }
                else if (!vW && vL && pp == 3 && mod3 && (opc == 0xCB || opc == 0xCC || opc == 0xCD) && (opc == 0xCB || vvvv == 15)) { /* SHA512 VEX forms */
                    mn = opc == 0xCB ? "vsha512rnds2" : opc == 0xCC ? "vsha512msg1" : "vsha512msg2";
                    form = opc == 0xCB ? 43 : opc == 0xCC ? 44 : 45;
                }
                else if (!vW && !mod3 && vvvv == 15 && (opc == 0xB0 || (opc == 0xB1 && (pp == 1 || pp == 2)))) { /* VCVTNEO*2PS / VBCSTNE*2PS mem */
                    mn = opc == 0xB0 ? (pp == 0 ? "vcvtneoph2ps" : pp == 1 ? "vcvtneeph2ps" : pp == 2 ? "vcvtneebf162ps" : "vcvtneobf162ps")
                                     : (pp == 1 ? "vbcstnesh2ps" : "vbcstnebf162ps");
                    form = 0; rsz = opc == 0xB0 ? 16 : 2;
                }
                else if (V2OVR[vW][pp][opc]) {
                    const char *ov = V2OVR[vW][pp][opc];
                    if (*ov) { int tf = 2; if (!map38_name(opc, vW, &tf) && opc == 0x72) tf = 0; mn = ov; form = tf; }
                }
                else if (pp == 1 && opc >= 0x96 && opc <= 0xBF && (opc & 0x0F) >= 6) { /* FMA3 */
                    const char *stem = (opc & 0x0F) == 6 ? "fmaddsub"
                        : (opc & 0x0F) == 7 ? "fmsubadd"
                        : ((opc & 0x0F) == 8 || (opc & 0x0F) == 9) ? "fmadd"
                        : ((opc & 0x0F) == 0xA || (opc & 0x0F) == 0xB) ? "fmsub"
                        : ((opc & 0x0F) == 0xC || (opc & 0x0F) == 0xD) ? "fnmadd" : "fnmsub";
                    const char *num = ((opc >> 4) & 3) == 1 ? "132" : ((opc >> 4) & 3) == 2 ? "213" : "231";
                    snprintf(mnb, sizeof mnb, "v%s%s%s", stem, num,
                             ((opc & 1) && (opc & 0x0F) != 7) ? (vW ? "sd" : "ss") : (vW ? "pd" : "ps"));
                    mn = mnb; form = 2;
                } else {
                    const char *n = map38_name(opc, vW, &form);
                    if (n && mod3 && (opc == 0x2A || (opc >= 0x2C && opc <= 0x2F) || opc == 0x8C || opc == 0x8E))
                        n = NULL; /* maskmov/movntdqa are memory-only */
                    if (n && (opc == 0x10 || opc == 0x14 || opc == 0x15 || (opc >= 0xC8 && opc <= 0xCD)))
                        n = NULL; /* blendv (0F38) and SHA are not VEX forms */
                    if (n && vW && ((opc >= 0x0C && opc <= 0x0F) || opc == 0x13 || opc == 0x18 ||
                                    (opc >= 0x2C && opc <= 0x2F) || opc == 0x58 || opc == 0x59 ||
                                    opc == 0x78 || opc == 0x79 || opc == 0xCF ||
                                    opc == 0xD2 || opc == 0xD3)) n = NULL;
                    if (n && vL && (opc == 0x41 || opc == 0xDB)) n = NULL; /* xmm-only */
                    if (n && (opc == 0x16 || opc == 0x36) && (!vL || pp != 1)) n = NULL; /* ymm-only, pp1 */
                    if (n && pp != 1 && ((opc >= 0x2C && opc <= 0x2F) || opc == 0x8C || opc == 0x8E)) n = NULL; /* maskmov pp1 */
                    if (n && opc == 0xCB && pp != 1) n = NULL; /* sha256rnds2 pp1 only (VEX) */
                    if (n && opc == 0x2A && pp != 1) n = NULL; /* movntdqa pp1 only */
                    if (n && (opc == 0xCC || opc == 0xCD) && pp != 1) n = NULL; /* sha256msg pp1 only */
                    if (n && opc == 0x19 && (vW || !vL || pp != 1)) n = NULL; /* vbroadcastsd: W0 L1 pp1 */
                    if (n && (opc == 0x1A || opc == 0x5A) && (vW || !vL || mod3 || pp != 1)) n = NULL;
                    if (n) { snprintf(mnb, sizeof mnb, "v%s", n); mn = mnb; }
                }
            } else if (map == 3) {
                const char *ov3 = V3OVR[vW][pp][opc];
                if (opc == 0xDE && pp == 1 && !vW && !vL) { mn = "vsm3rnds2"; form = 3; }
                else if (ov3) { if (*ov3) { int tf = 3; (void)map3a_name(opc, vW, 1, &tf); mn = ov3; form = tf; } }
                else if (opc == 0xF0 && pp == 3 && !vL) { mn = "rorx"; form = 32; rsz = vW ? 8 : 4; }
                else if (pp != 1) { }
                else if (opc >= 0x30 && opc <= 0x33 && !vL && mod3) { /* kshiftl/r */
                    snprintf(mnb, sizeof mnb, "kshift%c%c", opc < 0x32 ? 'r' : 'l',
                             (opc & 1) ? (vW ? 'q' : 'd') : (vW ? 'w' : 'b'));
                    mn = mnb; form = 22;
                } else if ((opc >= 0x5C && opc <= 0x5F) || (opc >= 0x68 && opc <= 0x6F) ||
                    (opc >= 0x78 && opc <= 0x7F)) { /* FMA4 (imm8 lane select) */
                    const char *stem = opc < 0x68 ? (opc < 0x5E ? "fmaddsub" : "fmsubadd")
                        : opc < 0x70 ? ((opc & 0xFC) == 0x68 ? "fmadd" : "fmsub")
                        : ((opc & 0xFC) == 0x78 ? "fnmadd" : "fnmsub");
                    const char *suf = opc < 0x68 ? ((opc & 1) ? "pd" : "ps")
                        : (opc & 3) == 0 ? "ps" : (opc & 3) == 1 ? "pd" : (opc & 3) == 2 ? "ss" : "sd";
                    snprintf(mnb, sizeof mnb, "v%s%s", stem, suf);
                    mn = mnb; form = 36;
                } else {
                    const char *n = map3a_name(opc, vW, 1, &form);
                    if (n && (opc == 0x00 || opc == 0x01 || opc == 0x06 || opc == 0x18 || opc == 0x19 ||
                              opc == 0x38 || opc == 0x39 || opc == 0x46) && !vL) n = NULL;
                    if (n && vL && (opc == 0x14 || opc == 0x15 || opc == 0x16 || opc == 0x17 || opc == 0x20 ||
                                    opc == 0x21 || opc == 0x22 || opc == 0x41 || opc == 0xDF ||
                                    (opc >= 0x60 && opc <= 0x63))) n = NULL; /* xmm-only */
                    if (n) { snprintf(mnb, sizeof mnb, "v%s", n); mn = mnb; }
                }
            }
            if (mn && map == 3 && opc == 0x20) { form = 3; rsz = 4; } /* vpinsrb: GP src + imm */
            else if (mn && map == 3 && opc == 0x22) { form = 3; rsz = vW ? 8 : 4; } /* vpinsrd/q */
            if (mn && map == 3 && (opc == 0x48 || opc == 0x49)) form = 37; /* vpermil2ps/pd */
            if (mn && map == 3 && opc >= 0x14 && opc <= 0x17) { form = 10; rsz = opc == 0x16 ? (vW ? 8 : 4) : 4; } /* vpextrb/w, vpextrd/q (W-sized), vextractps (r32 always): GP dest */
            if (mn && map == 3 && ((opc >= 0x5C && opc <= 0x5F) || (opc >= 0x68 && opc <= 0x6F) ||
                                   (opc >= 0x78 && opc <= 0x7F))) form = 36; /* FMA4 */
            if (mn && vvvv != 15 && form != 2 && form != 3 && form != 7 && form != 13 && form != 14 && form != 20 && form != 28 && form != 29 && form != 30 && form != 31 && form != 33 && form != 36 && form != 37 && form != 42 && form != 43) {
                mn = NULL; fail_full = 1; /* unused VEX.vvvv must be all-ones on 2-operand forms; reference rejects after ModRM */
            }
            L = x86_len_modrm(d, len, off, q, synth, addr67, rsz, isz, rm, sizeof rm,
                              &regf, &rip_disp, &has_rip, &imm);
            if (L < 0 && !mn && !fail_full) L = (int)(opc_end - off) - (map == 0 ? 1 : 0); /* truncated ModRM on rejected form: opcode-stage length known */
            if (L < 0) { fallback_db(o, d, len, off); return 1; }
            if (!mn && map == 2 && opc == 0x49 && !vW && !vL && pp != 2)
                fail_full = 1; /* tilecfg/tilezero entries keyed on (pp,W,L); operand constraint fails after ModRM */
            if (!mn) { /* rejection length: prefix+opcode (no ModRM), minus opcode when map==0; full length for fail_full gate classes */
                int fl = fail_full ? L : (int)(opc_end - off) - (map == 0 ? 1 : 0);
                if (fl < 1) fl = 1;
                o->len = fl; o->valid = false;
                snprintf(o->mnemonic, sizeof o->mnemonic, "db");
                db_bytes(o, d, fl, off);
                set_text(o);
                return fl;
            }
            if (map == 1 && opc == 0xC2 && (imm & 0xFFu) <= 7) {
                static const char *const PRED[8] = { "eq","lt","le","unord","neq","nlt","nle","ord" };
                snprintf(mnb, sizeof mnb, "vcmp%s%s", PRED[imm & 7], FPS4[pp]); mn = mnb;
            }
            {
                const char *vpx = (mn && mn_is_scalar(mn)) ? "xmm" : (vL ? "ymm" : "xmm");
                const char *vpxd = vpx, *vpxs = vpx;
                if (mn) {
                    if (strstr(mn, "pd2ps") || strstr(mn, "pd2dq") || strstr(mn, "ps2bf16") || strstr(mn, "ps2ph") ||
                        (map == 3 && (opc == 0x19 || opc == 0x39))) vpxd = "xmm"; /* halving converts/extracts */
                    if (strstr(mn, "ps2pd") || strstr(mn, "dq2pd") || strstr(mn, "ph2ps") ||
                        (map == 2 && pp == 1 && ((opc >= 0x20 && opc <= 0x25) || (opc >= 0x30 && opc <= 0x35)))) vpxs = "xmm"; /* doubling converts/extends */
                    if (map == 2 && pp == 1 && (opc == 0x18 || opc == 0x19)) vpxd = vL ? "ymm" : "xmm"; /* vbroadcastss/sd dest */
                }
                if (map == 1 && opc == 0x6E && pp == 1 && mod3)
                    snprintf(rm, sizeof rm, "%s", reg_name((d[q] & 7) | ((synth & 1) ? 8 : 0), vW ? 8 : 4, synth != 0));
                else if (mod3 && form != 7 && form != 9 && form != 10 && form != 24 && form != 26 && form != 27 && form != 28 && form != 29 && form != 30 && form != 32 && form != 33 && form != 34 && form != 35 && !(form == 3 && (opc == 0xC4 || opc == 0x20 || opc == 0x22))) {
                    const char *rmp = (form == 1) ? vpxd : vpxs;
                    if (map == 1 && (opc == 0xD1 || opc == 0xD2 || opc == 0xD3 || opc == 0xE1 || opc == 0xE2 ||
                                     opc == 0xF1 || opc == 0xF2 || opc == 0xF3)) rmp = "xmm"; /* shift count */
                    if (map == 3 && (opc == 0x18 || opc == 0x38)) rmp = "xmm"; /* vinsertf/i128 src */
                    if (map == 2 && (opc == 0x18 || opc == 0x19 || opc == 0x58 || opc == 0x59 ||
                                     (pp == 1 && (opc == 0x78 || opc == 0x79)))) rmp = "xmm"; /* broadcast from reg */
                    snprintf(rm, sizeof rm, "%s%d", rmp, (d[q] & 7) | ((synth & 1) ? 8 : 0));
                }
                snprintf(xr, sizeof xr, "%s%d", vpxd, regf & 15);
                snprintf(sr, sizeof sr, "%s%d", vpxs, (~vvvv) & 15);
            }
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
            switch (form) {
                case 1: snprintf(o->operands, sizeof o->operands, "%s, %s", rm, xr); break;
                case 2: case 7: snprintf(o->operands, sizeof o->operands, "%s, %s, %s", xr, sr, rm); break;
                case 3: case 4:
                    if (form == 3 && !(map == 1 && opc == 0xC2 && (imm & 0xFFu) <= 7))
                        snprintf(o->operands, sizeof o->operands, "%s, %s, %s, 0x%x", xr, sr, rm, imm & 0xFFu);
                    else if (form == 3)
                        snprintf(o->operands, sizeof o->operands, "%s, %s, %s", xr, sr, rm);
                    else
                        snprintf(o->operands, sizeof o->operands, "%s, %s, 0x%x", xr, rm, imm & 0xFFu);
                    break;
                case 5: snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(regf, (map == 1 && (opc == 0x50 || opc == 0xD7)) ? 4 : (vW ? 8 : 4), synth != 0), rm); break;
                case 6: snprintf(o->operands, sizeof o->operands, "%s, %s, 0x%x", reg_name(regf, 4, synth != 0), rm, imm & 0xFFu); break;
                case 9: case 10:
                    if (form == 9) snprintf(o->operands, sizeof o->operands, "%s, %s", rm, xr);
                    else snprintf(o->operands, sizeof o->operands, "%s, %s, 0x%x", rm, xr, imm & 0xFFu);
                    break;
                case 12: snprintf(o->operands, sizeof o->operands, "%s, %s, 0x%x", xr, rm, imm & 0xFFu); break;
                case 13: snprintf(o->operands, sizeof o->operands, "%s, %s, 0x%x", sr, rm, imm & 0xFFu); break;
                case 36: {
                    const char *ip = (mn && mn_is_scalar(mn)) ? "xmm" : (vL ? "ymm" : "xmm");
                    int ir = (int)((imm >> 4) & 0xFu);
                    if (vW) snprintf(o->operands, sizeof o->operands, "%s, %s, %s%d, %s", xr, sr, ip, ir, rm);
                    else snprintf(o->operands, sizeof o->operands, "%s, %s, %s, %s%d", xr, sr, rm, ip, ir);
                    break;
                }
                case 37: {
                    const char *ip = (mn && mn_is_scalar(mn)) ? "xmm" : (vL ? "ymm" : "xmm");
                    int ir = (int)((imm >> 4) & 0xFu);
                    if (vW) snprintf(o->operands, sizeof o->operands, "%s, %s, %s%d, %s, 0x%x", xr, sr, ip, ir, rm, imm & 0xFu);
                    else snprintf(o->operands, sizeof o->operands, "%s, %s, %s, %s%d, 0x%x", xr, sr, rm, ip, ir, imm & 0xFu);
                    break;
                }
                case 14: snprintf(o->operands, sizeof o->operands, "%s, %s, %s", rm, sr, xr); break;
                case 20: snprintf(o->operands, sizeof o->operands, "k%u, k%u, k%u", regf & 7, (~vvvv) & 7, d[q] & 7); break;
                case 21: snprintf(o->operands, sizeof o->operands, "k%u, k%u", regf & 7, d[q] & 7); break;
                case 22: snprintf(o->operands, sizeof o->operands, "k%u, k%u, 0x%x", regf & 7, d[q] & 7, imm & 0xFFu); break;
                case 24:
                    if (mod3) snprintf(o->operands, sizeof o->operands, "k%u, k%u", regf & 7, d[q] & 7);
                    else snprintf(o->operands, sizeof o->operands, "k%u, %s", regf & 7, rm);
                    break;
                case 25: snprintf(o->operands, sizeof o->operands, "%s, k%u", rm, regf & 7); break;
                case 26: snprintf(o->operands, sizeof o->operands, "k%u, %s", regf & 7, reg_name((d[q] & 7) | ((synth & 1) ? 8 : 0), rsz, synth != 0)); break;
                case 27: snprintf(o->operands, sizeof o->operands, "%s, k%u", reg_name(regf, rsz, synth != 0), d[q] & 7); break;
                case 28: snprintf(o->operands, sizeof o->operands, "%s, %s, %s", reg_name(regf, rsz, synth != 0), reg_name((~vvvv) & 15, rsz, synth != 0), mod3 ? reg_name((d[q] & 7) | ((synth & 1) ? 8 : 0), rsz, synth != 0) : rm); break;
                case 29: snprintf(o->operands, sizeof o->operands, "%s, %s, %s", reg_name(regf, rsz, synth != 0), mod3 ? reg_name((d[q] & 7) | ((synth & 1) ? 8 : 0), rsz, synth != 0) : rm, reg_name((~vvvv) & 15, rsz, synth != 0)); break;
                case 30: snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name((~vvvv) & 15, rsz, synth != 0), mod3 ? reg_name((d[q] & 7) | ((synth & 1) ? 8 : 0), rsz, synth != 0) : rm); break;
                case 31: snprintf(o->operands, sizeof o->operands, "%s, %s, %s, %s%d", xr, sr, rm, vL ? "ymm" : "xmm", (int)((imm >> 4) & 0xFu)); break;
                case 32: snprintf(o->operands, sizeof o->operands, "%s, %s, 0x%x", reg_name(regf, rsz, synth != 0), mod3 ? reg_name((d[q] & 7) | ((synth & 1) ? 8 : 0), rsz, synth != 0) : rm, imm & 0xFFu); break;
                case 33: snprintf(o->operands, sizeof o->operands, "tmm%u, tmm%u, tmm%u", regf & 7, d[q] & 7, (~vvvv) & 7); break;
                case 34: snprintf(o->operands, sizeof o->operands, "tmm%u, tmm%u", regf & 7, d[q] & 7); break;
                case 35: snprintf(o->operands, sizeof o->operands, "tmm%u", regf & 7); break;
                case 38: strip_riz(rm); snprintf(o->operands, sizeof o->operands, "tmm%u, %s", regf & 7, rm); break;
                case 39: strip_riz(rm); snprintf(o->operands, sizeof o->operands, "%s, tmm%u", rm, regf & 7); break;
                case 40: strip_riz(rm); snprintf(o->operands, sizeof o->operands, "%s", rm); break;
                case 41: snprintf(o->operands, sizeof o->operands, "%s", ""); break;
                case 42: snprintf(o->operands, sizeof o->operands, "%s, %s, %s", rm, reg_name(regf, rsz, synth != 0), reg_name((~vvvv) & 15, rsz, synth != 0)); break;
                case 43: snprintf(o->operands, sizeof o->operands, "%s, %s, xmm%u", xr, sr, (unsigned)((d[q] & 7) | ((synth & 1) ? 8 : 0))); break;
                case 44: snprintf(o->operands, sizeof o->operands, "%s, xmm%u", xr, (unsigned)((d[q] & 7) | ((synth & 1) ? 8 : 0))); break;
                case 45: snprintf(o->operands, sizeof o->operands, "%s, %s", xr, rm); break;
                default: snprintf(o->operands, sizeof o->operands, "%s, %s", xr, rm); break;
            }
            goto done;
        }
    }
    if (op == 0x62) { /* EVEX prefix (4 bytes): AVX-512 formatting for common forms.
                         *Register fields are 5 bits: dest = reg|R|R', src1 = ~vvvv|V',
                         *src2 (mod=3) = rm|B|X(inverted). LL selects xmm/ymm/zmm.
                         *Unresolved forms keep the length-correct db fallback.
                         *Mem base bit4 = P0.3, index bit4 = inverted P1.2. */
static const char *const E2OVR[2][4][256] = {
    [0][0] = { [0x50]="vpdpbuud", [0x51]="vpdpbuuds", [0x52]="vdpphps", [0x74]="vcvtbiasph2bf8", [0xD2]="vpdpwuud", [0xD3]="vpdpwuuds" },
    [0][1] = { [0x10]="", [0x11]="", [0x12]="", [0x16]="", [0x19]="", [0x36]="", [0x83]="", [0xB4]="", [0xB5]="", [0xC8]="", [0xCA]="", [0xCC]="" },
    [0][2] = { [0x10]="vpmovuswb", [0x11]="vpmovusdb", [0x12]="vpmovusqb", [0x13]="vpmovusdw", [0x14]="vpmovusqw", [0x15]="vpmovusqd", [0x20]="vpmovswb", [0x21]="vpmovsdb", [0x22]="vpmovsqb", [0x23]="vpmovsdw", [0x24]="vpmovsqw", [0x25]="vpmovsqd", [0x26]="vptestnmb", [0x27]="vptestnmd", [0x28]="vpmovm2b", [0x29]="vpmovb2m", [0x30]="vpmovwb", [0x31]="vpmovdb", [0x32]="vpmovqb", [0x33]="vpmovdw", [0x34]="vpmovqw", [0x35]="vpmovqd", [0x38]="vpmovm2d", [0x39]="vpmovd2m", [0x3A]="vpbroadcastmw2d", [0x50]="vpdpbsud", [0x51]="vpdpbsuds", [0x52]="vdpbf16ps", [0x72]="vcvtneps2bf16", [0x74]="vcvtph2bf8", [0xD2]="vpdpwsud", [0xD3]="vpdpwsuds", [0xDA]="vsm4key4" },
    [0][3] = { [0x50]="vpdpbssd", [0x51]="vpdpbssds", [0x68]="vp2intersectd", [0x72]="vcvtne2ps2bf16", [0x74]="vcvt2ph2bf8", [0xDA]="vsm4rnds4" },
    [1][1] = { [0x10]="vpsrlvw", [0x11]="vpsravw", [0x12]="vpsllvw", [0x19]="", [0x1C]="vpabsb", [0x1D]="vpabsw", [0x20]="vpmovsxbw", [0x21]="vpmovsxbd", [0x22]="vpmovsxbq", [0x23]="vpmovsxwd", [0x24]="vpmovsxwq", [0x30]="vpmovzxbw", [0x31]="vpmovzxbd", [0x32]="vpmovzxbq", [0x33]="vpmovzxwd", [0x34]="vpmovzxwq", [0x38]="vpminsb", [0x3A]="vpminuw", [0x3C]="vpmaxsb", [0x3E]="vpmaxuw", [0x46]="vpsravq", [0x59]="vpbroadcastq", [0x70]="vpshldvw", [0x72]="vpshrdvw", [0x83]="vpmultishiftqb", [0xB4]="vpmadd52luq", [0xB5]="vpmadd52huq", [0xC8]="", [0xCA]="", [0xCC]="" },
    [1][2] = { [0x26]="vptestnmw", [0x27]="vptestnmq", [0x28]="vpmovm2w", [0x29]="vpmovw2m", [0x2A]="vpbroadcastmb2q", [0x38]="vpmovm2q", [0x39]="vpmovq2m" },
    [1][3] = { [0x68]="vp2intersectq" },
};
static const char *const E3OVR[2][4][256] = {
    [0][0] = { [0x08]="vrndscaleph", [0x0A]="vrndscalesh", [0x26]="vgetmantph", [0x27]="vgetmantsh", [0x52]="vminmaxph", [0x53]="vminmaxsh", [0x56]="vreduceph", [0x57]="vreducesh", [0x66]="vfpclassph", [0x67]="vfpclasssh", [0xC2]="vcmpph" },
    [0][1] = { [0x02]="", [0x03]="valignd", [0x05]="", [0x08]="vrndscaleps", [0x09]="", [0x0A]="vrndscaless", [0x0B]="", [0x1E]="vpcmpud", [0x1F]="vpcmpd", [0x25]="vpternlogd", [0x26]="vgetmantps", [0x27]="vgetmantss", [0x3E]="vpcmpub", [0x3F]="vpcmpb", [0x42]="vdbpsadbw", [0x4A]="", [0x4B]="", [0x4C]="", [0x50]="vrangeps", [0x51]="vrangess", [0x52]="vminmaxps", [0x53]="vminmaxss", [0x54]="vfixupimmps", [0x55]="vfixupimmss", [0x56]="vreduceps", [0x57]="vreducess", [0x60]="", [0x61]="", [0x62]="", [0x63]="", [0x66]="vfpclassps", [0x67]="vfpclassss", [0x71]="vpshldd", [0x73]="vpshrdd", [0xDF]="" },
    [0][2] = { [0x42]="vmpsadbw", [0xC2]="vcmpsh" },
    [0][3] = { [0x08]="vrndscalebf16", [0x26]="vgetmantbf16", [0x52]="vminmaxbf16", [0x56]="vreducebf16", [0x66]="vfpclassbf16", [0xC2]="vcmpbf16" },
    [1][1] = { [0x03]="valignq", [0x05]="vpermilpd", [0x08]="", [0x09]="vrndscalepd", [0x0A]="", [0x0B]="vrndscalesd", [0x0F]="", [0x1E]="vpcmpuq", [0x1F]="vpcmpq", [0x21]="", [0x25]="vpternlogq", [0x26]="vgetmantpd", [0x27]="vgetmantsd", [0x3E]="vpcmpuw", [0x3F]="vpcmpw", [0x42]="", [0x50]="vrangepd", [0x51]="vrangesd", [0x52]="vminmaxpd", [0x53]="vminmaxsd", [0x54]="vfixupimmpd", [0x55]="vfixupimmsd", [0x56]="vreducepd", [0x57]="vreducesd", [0x60]="", [0x61]="", [0x62]="", [0x63]="", [0x66]="vfpclasspd", [0x67]="vfpclasssd", [0x70]="vpshldw", [0x71]="vpshldq", [0x72]="vpshrdw", [0x73]="vpshrdq", [0xDF]="" },
};
static const unsigned char INTMASK[256] = { [0x10]=2, [0x11]=2, [0x14]=2, [0x15]=2, [0x28]=2, [0x29]=2, [0x2E]=2, [0x2F]=2, [0x51]=2, [0x54]=2, [0x55]=2, [0x56]=2, [0x57]=2, [0x58]=2, [0x59]=2, [0x5A]=2, [0x5C]=2, [0x5D]=2, [0x5E]=2, [0x5F]=2, [0x62]=1, [0x66]=1, [0x6A]=1, [0x6B]=1, [0x6C]=2, [0x6D]=2, [0x70]=1, [0x76]=1, [0x92]=1, [0x93]=1, [0xC2]=2, [0xC6]=2, [0xD1]=1, [0xD2]=1, [0xD3]=2, [0xD4]=2, [0xE1]=1, [0xE6]=2, [0xF1]=1, [0xF2]=1, [0xF3]=2, [0xF4]=2, [0xFA]=1, [0xFB]=2, [0xFE]=1 };
        static const char *const EINT[256] = {
            [0x60]="punpcklbw",[0x61]="punpcklwd",[0x62]="punpckldq",[0x63]="packsswb",
            [0x64]="pcmpgtb",[0x65]="pcmpgtw",[0x66]="pcmpgtd",[0x67]="packuswb",
            [0x68]="punpckhbw",[0x69]="punpckhwd",[0x6A]="punpckhdq",[0x6B]="packssdw",
            [0x6C]="punpcklqdq",[0x6D]="punpckhqdq",
            [0x74]="pcmpeqb",[0x75]="pcmpeqw",[0x76]="pcmpeqd",
            [0xD1]="psrlw",[0xD2]="psrld",[0xD3]="psrlq",[0xD4]="paddq",[0xD5]="pmullw",
            [0xD8]="psubusb",[0xD9]="psubusw",[0xDA]="pminub",[0xDB]="pand",
            [0xDC]="paddusb",[0xDD]="paddusw",[0xDE]="pmaxub",[0xDF]="pandn",
            [0xE0]="pavgb",[0xE1]="psraw",[0xE2]="psrad",[0xE3]="pavgw",
            [0xE4]="pmulhuw",[0xE5]="pmulhw",[0xE8]="psubsb",[0xE9]="psubsw",
            [0xEA]="pminsw",[0xEB]="por",[0xEC]="paddsb",[0xED]="paddsw",
            [0xEE]="pmaxsw",[0xEF]="pxor",[0xF1]="psllw",[0xF2]="pslld",
            [0xF3]="psllq",[0xF4]="pmuludq",[0xF5]="pmaddwd",[0xF6]="psadbw",
            [0xF8]="psubb",[0xF9]="psubw",[0xFA]="psubd",[0xFB]="psubq",
            [0xFC]="paddb",[0xFD]="paddw",[0xFE]="paddd"
        };
        size_t q = p;
        static const char *const FPS4[4] = { "ps","pd","ss","sd" };
        int map, isz = 0, synth, opc, pp, eW, LL, ez, eb, aaa, vvvv, form = 0, rsz = 4;
        int mod3, reg3;
        int vsib_idx_ll = -1;
        const char *mn = NULL;
        int fail_full = 0; /* gate class whose rejection consumes the full ModRM (reference-decoder behavior) */
        char mnb[24], dst[40], sr1[16];
        uint8_t P0, P1, P2;
        static const char *const VECP[3] = { "xmm","ymm","zmm" };
        if (q + 2 >= len) { fallback_db(o, d, len, off); return 1; }
        P0 = d[q]; P1 = d[q + 1]; P2 = d[q + 2];
        map = P0 & 3;
        pp = P1 & 3; eW = (P1 >> 7) & 1; vvvv = (P1 >> 3) & 15;
        LL = (P2 >> 5) & 3; ez = (P2 >> 7) & 1; eb = (P2 >> 4) & 1; aaa = P2 & 7;
        synth = 0x40 | (((P0 >> 7) & 1) ? 0 : 4) | (((P0 >> 6) & 1) ? 0 : 2) |
                (((P0 >> 5) & 1) ? 0 : 1) | (eW ? 8 : 0);
        q += 3;
        if (q >= len) { fallback_db(o, d, len, off); return 1; }
        opc = d[q++];
        size_t opc_end = q; /* rejection length stops here (reference decoder consumes prefix+opcode only) */
        mod3 = (q < len && ((d[q] >> 6) & 3) == 3);
        reg3 = (q < len) ? (d[q] >> 3) & 7 : 0;
        if (map == 3) isz = 1;
        else if (map == 1 && (opc == 0x0C || opc == 0x0D || opc == 0x0E || opc == 0x0F ||
                 (opc >= 0x70 && opc <= 0x73) || opc == 0xC2 || opc == 0xC4 ||
                 opc == 0xC5 || opc == 0xC6)) isz = 1;
        if ((LL < 3 || (eb && mod3)) && map >= 1 && map <= 3) {
            int wok = (pp == 0 || pp == 2) ? !eW : eW; /* FP: ps/ss need W0, pd/sd need W1 */
            if (map == 1) {
                if (opc == 0x10 || opc == 0x11) {
                    static const char *const T[4] = { "vmovups","vmovupd","vmovss","vmovsd" };
                    mn = wok ? T[pp] : NULL;
                    if (pp >= 2 && mod3) form = (opc == 0x11) ? 14 : 2;
                    else form = (opc == 0x11) ? 1 : 0;
                } else if (opc == 0x12) {
                    mn = pp == 2 ? (eW ? NULL : "vmovsldup") : pp == 3 ? (eW ? "vmovddup" : NULL)
                       : !wok || LL ? NULL : pp == 1 ? (mod3 ? NULL : "vmovlpd")
                       : mod3 ? "vmovhlps" : "vmovlps";
                    if (pp <= 1) form = 2; /* vmovlps/hlps/lpd merge src1 */
                } else if (opc == 0x13) { mn = (mod3 || pp >= 2 || LL || !wok) ? NULL : pp == 1 ? "vmovlpd" : "vmovlps"; form = 1; }
                else if (opc == 0x14) { mn = pp == 0 && wok ? "vunpcklps" : pp == 1 && wok ? "vunpcklpd" : NULL; form = 2; }
                else if (opc == 0x15) { mn = pp == 0 && wok ? "vunpckhps" : pp == 1 && wok ? "vunpckhpd" : NULL; form = 2; }
                else if (opc == 0x16) { mn = pp == 2 ? (eW ? NULL : "vmovshdup") : pp == 3 ? NULL
                       : !wok || LL ? NULL : pp == 1 ? (mod3 ? NULL : "vmovhpd") : mod3 ? "vmovlhps" : "vmovhps";
                    if (pp <= 1) form = 2; /* vmovhps/lhps/hpd merge src1 */ }
                else if (opc == 0x17) { mn = (mod3 || pp >= 2 || LL || !wok) ? NULL : pp == 1 ? "vmovhpd" : "vmovhps"; form = 1; }
                else if (opc == 0x28 || opc == 0x29) { mn = pp == 0 && wok ? "vmovaps" : pp == 1 && wok ? "vmovapd" : NULL; form = (opc == 0x29) ? 1 : 0; }
                else if (opc == 0x2A) {
                    if (pp == 2) { mn = "vcvtsi2ss"; form = 7; rsz = eW ? 8 : 4; }
                    else if (pp == 3) { mn = "vcvtsi2sd"; form = 7; rsz = eW ? 8 : 4; }
                } else if (opc == 0x2B) { mn = (mod3 || pp >= 2 || eb || !wok) ? NULL : pp == 0 ? "vmovntps" : "vmovntpd"; form = 1; }
                else if (opc == 0x2E) mn = !wok ? NULL : pp == 0 ? "vucomiss" : pp == 1 ? "vucomisd" : pp == 2 ? "vucomxss" : "vucomxsd";
                else if (opc == 0x2F) mn = !wok ? NULL : pp == 0 ? "vcomiss" : pp == 1 ? "vcomisd" : pp == 2 ? "vcomxss" : "vcomxsd";
                else if (opc == 0x2C) { mn = pp == 2 ? "vcvttss2si" : pp == 3 ? "vcvttsd2si" : NULL; form = 5; }
                else if (opc == 0x2D) { mn = pp == 2 ? "vcvtss2si" : pp == 3 ? "vcvtsd2si" : NULL; form = 5; }
                else if (opc == 0x50) { mn = NULL; } /* vmovmskps/pd dropped in EVEX */
                else if (opc == 0x51) { if (wok) { snprintf(mnb, sizeof mnb, "vsqrt%s", FPS4[pp]); mn = mnb; form = pp >= 2 ? 2 : 0; } }
                else if (opc == 0x52) mn = NULL; /* vrsqrtps/ss dropped in EVEX */
                else if (opc == 0x53) mn = NULL; /* vrcpps/ss dropped in EVEX */
                else if (opc >= 0x54 && opc <= 0x57) {
                    const char *stem = opc == 0x54 ? "vand" : opc == 0x55 ? "vandn" : opc == 0x56 ? "vor" : "vxor";
                    if (pp <= 1 && wok) { snprintf(mnb, sizeof mnb, "%s%s", stem, pp == 1 ? "pd" : "ps"); mn = mnb; }
                    form = 2;
                } else if (opc == 0x58 || opc == 0x59 || opc == 0x5C || opc == 0x5D || opc == 0x5E || opc == 0x5F) {
                    const char *stem = opc == 0x58 ? "vadd" : opc == 0x59 ? "vmul" : opc == 0x5C ? "vsub"
                                     : opc == 0x5D ? "vmin" : opc == 0x5E ? "vdiv" : "vmax";
                    if (wok) { snprintf(mnb, sizeof mnb, "%s%s", stem, FPS4[pp]); mn = mnb; }
                    form = 2;
                } else if (opc == 0x5A) {
                    mn = !wok ? NULL : pp == 0 ? "vcvtps2pd" : pp == 1 ? "vcvtpd2ps" : pp == 2 ? "vcvtss2sd" : "vcvtsd2ss";
                    form = pp >= 2 ? 2 : 0;
                }
                else if (opc == 0x5B) mn = eW ? (pp == 0 || (pp == 1 && !LL) ? "vcvtqq2ps" : NULL)
                    : pp == 0 ? "vcvtdq2ps" : pp == 1 ? "vcvtps2dq" : pp == 2 ? "vcvttps2dq" : NULL;
                else if (opc == 0x6F) mn = pp == 1 ? (eW ? "vmovdqa64" : "vmovdqa32")
                    : pp == 2 ? (eW ? "vmovdqu64" : "vmovdqu32") : pp == 3 ? (eW ? "vmovdqu16" : "vmovdqu8") : NULL;
                else if (opc == 0x7F) {
                    mn = pp == 1 ? (eW ? "vmovdqa64" : "vmovdqa32")
                       : pp == 2 ? (eW ? "vmovdqu64" : "vmovdqu32") : pp == 3 ? (eW ? "vmovdqu16" : "vmovdqu8") : NULL;
                    form = 1;
                }
                else if (opc == 0x6E) { if (pp == 1 && !LL) { mn = eW ? "vmovq" : "vmovd"; form = 8; rsz = eW ? 8 : 4; } }
                else if (opc == 0x7E) {
                    if (pp == 1 && !LL) { mn = eW ? "vmovq" : "vmovd"; form = 9; rsz = eW ? 8 : 4; }
                    else if (pp == 2 && !LL) mn = eW ? "vmovq" : "vmovd";
                } else if (opc == 0x70) {
                    mn = pp == 1 ? (eW ? NULL : "vpshufd") : pp == 2 ? "vpshufhw"
                       : pp == 3 ? "vpshuflw" : NULL; form = 4;
                } else if (opc == 0x71 || opc == 0x72) {
                    const char *stem = NULL;
                    if (pp == 1) {
                        if (opc == 0x71) stem = reg3 == 2 ? "vpsrlw" : reg3 == 4 ? "vpsraw" : reg3 == 6 ? "vpsllw" : NULL;
                        else if (reg3 == 0) stem = eW ? "vprorq" : "vprord";
                        else if (reg3 == 1) stem = eW ? "vprolq" : "vprold";
                        else if (reg3 == 2) stem = eW ? NULL : "vpsrld";
                        else if (reg3 == 4) stem = eW ? "vpsraq" : "vpsrad";
                        else if (reg3 == 6) stem = eW ? NULL : "vpslld";
                    }
                    if (stem) { mn = stem; form = 13; }
                } else if (opc == 0x73) {
                    const char *m73 = reg3 == 2 ? (eW ? NULL : "vpsrlq") : reg3 == 3 ? "vpsrldq" : reg3 == 6 ? (eW ? "vpsllq" : NULL) : reg3 == 7 ? "vpslldq" : NULL;
                    if (pp == 1 && m73) { mn = m73; form = 13; }
                } else if (opc == 0x7C || opc == 0x7D || opc == 0xD0) { mn = NULL; }
                else if (opc == 0xC2) { if (wok) { snprintf(mnb, sizeof mnb, "vcmp%s", FPS4[pp]); mn = mnb; } form = 16; }
                else if (opc == 0xC4) { if (pp == 1 && !LL) { mn = "vpinsrw"; form = 22; rsz = 4; } }
                else if (opc == 0xC5) { if (mod3 && pp == 1 && !LL) { mn = "vpextrw"; form = 6; } }
                else if (opc >= 0x90 && opc <= 0x93 && !LL && !eb && !aaa && !ez) { /* EVEX kmov */
                    const char *suf = NULL;
                    if (opc <= 0x91) suf = pp == 0 ? (eW ? "q" : "w") : pp == 1 ? (eW ? "d" : "b") : NULL;
                    else suf = !eW && pp == 0 ? "w" : !eW && pp == 1 ? "b" : !eW && pp == 3 ? "d" : eW && pp == 3 ? "q" : NULL;
                    if (suf && (opc == 0x92 || opc == 0x93 ? mod3 : (opc == 0x90 || !mod3))) {
                        snprintf(mnb, sizeof mnb, "kmov%s", suf); mn = mnb;
                        form = opc == 0x90 ? 47 : opc == 0x91 ? 48 : opc == 0x92 ? 49 : 50;
                        rsz = suf[0] == 'b' ? 1 : suf[0] == 'w' ? 2 : suf[0] == 'd' ? 4 : 8;
                        if (opc >= 0x92 && suf[0] != 'q') rsz = 4;
                    }
                }
                else if (opc == 0xC6) { mn = pp == 0 && wok ? "vshufps" : pp == 1 && wok ? "vshufpd" : NULL; form = 3; }
                else if (opc == 0xD6) { if (pp == 1 && !LL) { mn = eW ? "vmovq" : "vmovd"; form = (eW || !mod3) ? 25 : 0; rsz = eW ? 8 : 4; } }
                else if (opc == 0x78 || opc == 0x79 || opc == 0x7A || opc == 0x7B) {
                    if (pp <= 1) {
                        if (pp == 1) mn = eW ? (opc == 0x78 ? "vcvttpd2uqq" : opc == 0x79 ? "vcvtpd2uqq" : opc == 0x7A ? "vcvttpd2qq" : "vcvtpd2qq")
                                             : (opc == 0x78 ? "vcvttps2uqq" : opc == 0x79 ? "vcvtps2uqq" : opc == 0x7A ? "vcvttps2qq" : "vcvtps2qq");
                        else mn = opc >= 0x7A ? NULL
                                     : eW ? (opc == 0x78 ? "vcvttpd2udq" : "vcvtpd2udq")
                                     : (opc == 0x78 ? "vcvttps2udq" : "vcvtps2udq");
                    } else if (opc == 0x78) { mn = pp == 2 ? "vcvttss2usi" : "vcvttsd2usi"; form = 5; }
                    else if (opc == 0x79) { mn = pp == 2 ? "vcvtss2usi" : "vcvtsd2usi"; form = 5; }
                    else if (opc == 0x7A) mn = eW ? (pp == 2 ? "vcvtuqq2pd" : "vcvtuqq2ps")
                                                  : pp == 2 ? "vcvtudq2pd" : "vcvtudq2ps";
                    else { mn = pp == 2 ? "vcvtusi2ss" : "vcvtusi2sd"; form = 7; rsz = eW ? 8 : 4; }
                }
                else if (opc == 0xE6) mn = pp == 1 ? (eW ? "vcvttpd2dq" : NULL)
                    : pp == 2 ? (eW ? "vcvtqq2pd" : "vcvtdq2pd") : pp == 3 && eW ? "vcvtpd2dq" : NULL;
                else if (opc == 0xE7) { if (pp == 1 && !mod3 && !eW) { mn = "vmovntdq"; form = 1; } }
                else if (opc == 0xD7) { } /* vpmovmskb dropped in EVEX per oracle */
                else if (pp == 1 && EINT[opc] && (!INTMASK[opc] || (INTMASK[opc] & (eW ? 2 : 1)))) {
                    if (opc == 0xEF) mn = eW ? "vpxorq" : "vpxord";
                    else if (opc == 0xDB) mn = eW ? "vpandq" : "vpandd";
                    else if (opc == 0xEB) mn = eW ? "vporq" : "vpord";
                    else if (opc == 0xDF) mn = eW ? "vpandnq" : "vpandnd";
                    else if (opc == 0xD4) mn = eW ? "vpaddq" : NULL;
                    else if (opc == 0xFB) mn = eW ? "vpsubq" : NULL;
                    else if (opc == 0xFA) mn = eW ? NULL : "vpsubd";
                    else if (opc == 0xD1) mn = eW ? NULL : "vpsrlw";
                    else if (opc == 0xD2) mn = eW ? NULL : "vpsrld";
                    else if (opc == 0xD3) mn = eW ? "vpsrlq" : NULL;
                    else if (opc == 0xE1) mn = eW ? NULL : "vpsraw";
                    else if (opc == 0xE2) mn = eW ? "vpsraq" : "vpsrad";
                    else if (opc == 0xF1) mn = eW ? NULL : "vpsllw";
                    else if (opc == 0xF2) mn = eW ? NULL : "vpslld";
                    else if (opc == 0xF3) mn = eW ? "vpsllq" : NULL;
                    else if (opc == 0x6C) mn = eW ? "vpunpcklqdq" : NULL;
                    else if (opc == 0x6D) mn = eW ? "vpunpckhqdq" : NULL;
                    else { snprintf(mnb, sizeof mnb, "v%s", EINT[opc]); mn = mnb; }
                    form = ((opc >= 0x64 && opc <= 0x66) || (opc >= 0x74 && opc <= 0x76)) ? 16 : 2; /* compares: k dest */
                }
            } else if (map == 2) {
                const char *ov = E2OVR[eW][pp][opc];
                if (LL == 0 && !eb && ((opc == 0xF2 && (pp == 0 || (pp == 1 && eW))) ||
                        (opc == 0xF5 && (pp != 1 || eW)) || (opc == 0xF6 && pp == 3) || opc == 0xF7)) { /* BMI2 GP forms */
                    if (opc == 0xF2) { mn = "andn"; form = 28; }
                    else if (opc == 0xF5) { mn = pp == 2 ? "pext" : pp == 3 ? "pdep" : "bzhi"; form = (pp == 0 || pp == 1) ? 29 : 28; }
                    else if (opc == 0xF6) { mn = "mulx"; form = 28; }
                    else { mn = pp == 0 ? "bextr" : pp == 1 ? "shlx" : pp == 2 ? "sarx" : "shrx"; form = 29; }
                    rsz = eW ? 8 : 4;
                }
                else if (pp == 1 && opc >= 0xE0 && opc <= 0xEF && LL == 0 && !mod3) { /* cmpccxadd */
                    static const char *const CC[16] = { "o","no","b","ae","e","ne","be","a","s","ns","p","np","l","ge","le","g" };
                    snprintf(mnb, sizeof mnb, "cmp%sxadd", CC[opc & 15]);
                    mn = mnb; form = 18; rsz = eW ? 8 : 4;
                }
                else if (pp == 1 && !eb && !ez && aaa && !mod3 && vvvv == 15 && (opc == 0x92 || opc == 0x93 || opc == 0xA2 || opc == 0xA3)) { /* VSIB gather/scatter */
                    static const char *const GTH[2][2] = { { "vgatherdps", "vgatherdpd" }, { "vgatherqps", "vgatherqpd" } };
                    static const char *const SCT[2][2] = { { "vscatterdps", "vscatterdpd" }, { "vscatterqps", "vscatterqpd" } };
                    int qv = (opc & 15) == 3;
                    mn = (opc >= 0xA2 ? SCT : GTH)[qv][eW];
                    form = opc >= 0xA2 ? 52 : 0;
                    vsib_idx_ll = qv && !eW ? LL : (!qv && eW && LL ? LL - 1 : LL);
                }
                else if (opc == 0x49 && pp <= 1 && !eW && !LL && !eb && !aaa && !ez && !mod3 && reg3 == 0) { /* EVEX tilecfg */
                    mn = pp == 0 ? "ldtilecfg" : "sttilecfg"; form = 51;
                }
                else if (!eW && LL == 2 && !aaa && mod3 && ((opc == 0x4A && (pp == 1 || pp == 2)) || opc == 0x6D)) { /* AMX tile-row EVEX */
                    mn = opc == 0x4A ? (pp == 1 ? "tilemovrow" : "tcvtrowd2ps")
                                     : pp == 0 ? "tcvtrowps2phh" : pp == 1 ? "tcvtrowps2phl" : pp == 2 ? "tcvtrowps2bf16l" : "tcvtrowps2bf16h";
                    form = 46; rsz = 4;
                } else if (ov && *ov) { mn = ov;
                    form = (opc == 0x26 || opc == 0x27 || opc == 0x8F || opc == 0x68) ? 16
                         : (opc == 0x29 || opc == 0x39) ? 17
                         : (pp == 2 && (opc == 0x28 || opc == 0x38 || opc == 0x2A || opc == 0x3A)) ? 24
                         : (opc == 0x63 || opc == 0x8A || opc == 0x8B ||
                            (pp == 2 && ((opc >= 0x10 && opc <= 0x15) || (opc >= 0x20 && opc <= 0x25) ||
                                         (opc >= 0x30 && opc <= 0x35)))) ? 1
                         : (opc == 0x1C || opc == 0x1D || opc == 0x1E || opc == 0x59 ||
                            (opc == 0x74 && pp == 2) || (opc == 0x72 && pp == 2) ||
                            (pp == 1 && ((opc >= 0x20 && opc <= 0x25) || (opc >= 0x30 && opc <= 0x35)))) ? 0 : 2;
                    if (pp != 1 && !mod3 && (opc == 0x28 || opc == 0x29 || opc == 0x38 ||
                                             opc == 0x39 || opc == 0x2A || opc == 0x3A)) mn = NULL; }
                else if (ov && !LL && !(pp == 1 && (opc == 0xC8 || opc == 0xCA || opc == 0xCC))) { } /* packed rcp28/exp2 take E2A path at LL0 (rounding forms) */
                else if (pp != 1) {
                    if (opc == 0x52 && pp == 3 && LL == 2 && !eW && !mod3) { mn = "vp4dpwssd"; form = 2; }
                    else if (opc == 0x53 && pp == 3 && LL == 2 && !eW && !mod3) { mn = "vp4dpwssds"; form = 2; }
                    else if (opc == 0x9A && pp == 3 && LL == 2 && !eW && !mod3) { mn = "v4fmaddps"; form = 2; }
                    else if (opc == 0x9B && pp == 3 && !eW && !mod3) { mn = "v4fmaddss"; form = 2; }
                    else if (opc == 0xAA && pp == 3 && LL == 2 && !eW && !mod3) { mn = "v4fnmaddps"; form = 2; }
                    else if (opc == 0xAB && pp == 3 && !eW && !mod3) { mn = "v4fnmaddss"; form = 2; }
                }
                else if (opc >= 0x96 && opc <= 0xBF && (opc & 0x0F) >= 6) {
                    const char *stem = (opc & 0x0F) == 6 ? "fmaddsub"
                        : (opc & 0x0F) == 7 ? "fmsubadd"
                        : ((opc & 0x0F) == 8 || (opc & 0x0F) == 9) ? "fmadd"
                        : ((opc & 0x0F) == 0xA || (opc & 0x0F) == 0xB) ? "fmsub"
                        : ((opc & 0x0F) == 0xC || (opc & 0x0F) == 0xD) ? "fnmadd" : "fnmsub";
                    const char *num = ((opc >> 4) & 3) == 1 ? "132" : ((opc >> 4) & 3) == 2 ? "213" : "231";
                    snprintf(mnb, sizeof mnb, "v%s%s%s", stem, num,
                             ((opc & 1) && (opc & 0x0F) != 7) ? (eW ? "sd" : "ss") : (eW ? "pd" : "ps"));
                    mn = mnb; form = 2;
                } else if (opc == 0x2C) { mn = eW ? "vscalefpd" : "vscalefps"; form = 2; }
                else if (opc == 0x2D) { mn = eW ? "vscalefsd" : "vscalefss"; form = 2; }
                else if (opc == 0x1B) {
                    if (!mod3 && LL == 2) { mn = eW ? "vbroadcastf64x4" : "vbroadcastf32x8"; form = 0; }
                } else {
                    static const char *const E2A[256] = { /* W0 names */
                        [0x16]="vpermps",[0x36]="vpermd",
                        [0x14]="vprorvd",[0x15]="vprolvd",
                        [0x26]="vptestmb",[0x27]="vptestmd",
                        [0x42]="vgetexpps",[0x43]="vgetexpss",[0x44]="vplzcntd",
                        [0x4C]="vrcp14ps",[0x4D]="vrcp14ss",[0x4E]="vrsqrt14ps",[0x4F]="vrsqrt14ss",
                        [0x50]="vpdpbusd",[0x51]="vpdpbusds",[0x52]="vpdpwssd",[0x53]="vpdpwssds",
                        [0x54]="vpopcntb",[0x55]="vpopcntd",
                        [0x62]="vpexpandb",[0x63]="vpcompressb",
                        [0x64]="vpblendmd",[0x65]="vblendmps",[0x66]="vpblendmb",
                        [0x67]="vcvt2ps2phx",
                        [0x71]="vpshldvd",[0x73]="vpshrdvd",
                        [0x75]="vpermi2b",[0x76]="vpermi2d",[0x77]="vpermi2ps",
                        [0x7A]="vpbroadcastb",[0x7B]="vpbroadcastw",[0x7C]="vpbroadcastd",
                        [0x7D]="vpermt2b",[0x7E]="vpermt2d",[0x7F]="vpermt2ps",
                        [0x88]="vexpandps",[0x89]="vpexpandd",[0x8A]="vcompressps",[0x8B]="vpcompressd",
                        [0x8D]="vpermb",[0x8F]="vpshufbitqmb",
                        [0xC4]="vpconflictd",[0xC8]="vexp2ps",[0xCA]="vrcp28ps",
                        [0xCB]="vrcp28ss",[0xCC]="vrsqrt28ps",[0xCD]="vrsqrt28ss"
                    };
                    static const char *const E2B[256] = { /* W1 names */
                        [0x14]="vprorvq",[0x15]="vprolvq",[0x1F]="vpabsq",
                        [0x16]="vpermpd",[0x36]="vpermq",
                        [0x10]="vpsrlvw",[0x11]="vpsravw",[0x12]="vpsllvw",
                        [0x26]="vptestmw",[0x27]="vptestmq",
                        [0x42]="vgetexppd",[0x43]="vgetexpsd",[0x44]="vplzcntq",
                        [0x4C]="vrcp14pd",[0x4D]="vrcp14sd",[0x4E]="vrsqrt14pd",[0x4F]="vrsqrt14sd",
                        [0x54]="vpopcntw",[0x55]="vpopcntq",
                        [0x62]="vpexpandw",[0x63]="vpcompressw",
                        [0x64]="vpblendmq",[0x65]="vblendmpd",[0x66]="vpblendmw",
                        [0x71]="vpshldvq",[0x73]="vpshrdvq",
                        [0x7C]="vpbroadcastq",
                        [0x75]="vpermi2w",[0x76]="vpermi2q",[0x77]="vpermi2pd",
                        [0x7D]="vpermt2w",[0x7E]="vpermt2q",[0x7F]="vpermt2pd",
                        [0x88]="vexpandpd",[0x89]="vpexpandq",[0x8A]="vcompresspd",[0x8B]="vpcompressq",
                        [0x8D]="vpermw",[0xC4]="vpconflictq",[0xC8]="vexp2pd",
                        [0xCA]="vrcp28pd",[0xCB]="vrcp28sd",[0xCC]="vrsqrt28pd",[0xCD]="vrsqrt28sd"
                    };
                    const char *en = eW ? E2B[opc] : E2A[opc];
                    if (E2A[opc] || E2B[opc]) {
                        if (en) {
                            mn = en;
                            form = (opc == 0x26 || opc == 0x27 || opc == 0x8F) ? 16
                                 : (opc == 0x63 || opc == 0x8A || opc == 0x8B) ? 1
                                 : (opc >= 0x7A && opc <= 0x7C) ? 8
                                 : (opc == 0x1F || opc == 0x42 || opc == 0x44 || opc == 0x4C ||
                                    opc == 0x4E || opc == 0x54 || opc == 0x55 || opc == 0x62 ||
                                    opc == 0x88 || opc == 0x89 || opc == 0xC4 || opc == 0xC8 ||
                                    opc == 0xCA || opc == 0xCC) ? 0 : 2;
                            if (form == 8) rsz = (opc == 0x7C && eW) ? 8 : 4;
                            if (form == 8 && !mod3) mn = NULL;
                        }
                    } else {
                        const char *n = map38_name(opc, eW, &form);
                        if (n && (opc >= 0x01 && opc <= 0x0A) && opc != 0x04 && opc != 0x0B) n = NULL;
                        if (n && (opc == 0x0E || opc == 0x0F || opc == 0x17 || opc == 0x41 ||
                                  opc == 0xDB || opc == 0x8C || opc == 0x8E ||
                                  opc == 0x2E || opc == 0x2F)) n = NULL;
                        if (n && mod3 && opc == 0x2A) n = NULL;
                        if (n && (opc == 0x10 || opc == 0x14 || opc == 0x15 || (opc >= 0xC8 && opc <= 0xCD)))
                            n = NULL;
                        if (n && eW && ((opc == 0x0C || opc == 0x0E || opc == 0x0F) || opc == 0x13 || opc == 0x18 ||
                                        (opc >= 0x20 && opc <= 0x25) || (opc >= 0x30 && opc <= 0x35) ||
                                        opc == 0x58 || opc == 0x78 || opc == 0x79 ||
                                        opc == 0xCF || opc == 0xD2 || opc == 0xD3 ||
                                        (opc >= 0x1C && opc <= 0x1E) || opc == 0x2A || opc == 0x2B ||
                                        opc == 0x38 || opc == 0x3A || opc == 0x3C || opc == 0x3E)) n = NULL;
                        if (n && opc == 0x0D && !eW) n = NULL;
                        if (n && !eW && (opc == 0x83 || opc == 0xB4 || opc == 0xB5)) n = NULL; /* W1-only EVEX forms */
                        if (n && (opc == 0x28 || opc == 0x29 || opc == 0x37) && !eW) n = NULL;
                        if (opc == 0x19) { mn = LL ? (eW ? "vbroadcastsd" : "vbroadcastf32x2") : NULL; form = 0; }
                        else if (opc == 0x1A) { mn = (!mod3 && LL) ? (eW ? "vbroadcastf64x2" : "vbroadcastf32x4") : NULL; form = 0; }
                        else if (opc == 0x5A) { mn = (!mod3 && LL) ? (eW ? "vbroadcasti64x2" : "vbroadcasti32x4") : NULL; form = 0; }
                        else if (opc == 0x5B) { mn = (!mod3 && LL == 2) ? (eW ? "vbroadcasti64x4" : "vbroadcasti32x8") : NULL; form = 0; }
                        else if (opc == 0x59) { mn = eW ? "vpbroadcastq" : "vbroadcasti32x2"; form = eW ? 8 : 0; rsz = eW ? 8 : 4; }
                        else if (n) {
                            if (opc == 0x39) mn = eW ? "vpminsq" : "vpminsd";
                            else if (opc == 0x3B) mn = eW ? "vpminuq" : "vpminud";
                            else if (opc == 0x3D) mn = eW ? "vpmaxsq" : "vpmaxsd";
                            else if (opc == 0x3F) mn = eW ? "vpmaxuq" : "vpmaxud";
                            else if (opc == 0x40) mn = eW ? "vpmullq" : "vpmulld";
                            else if (opc == 0x1C || opc == 0x1D || opc == 0x1E || (pp == 1 && ((opc >= 0x20 && opc <= 0x25) || (opc >= 0x30 && opc <= 0x35)))) {
                                snprintf(mnb, sizeof mnb, "v%s", n); mn = mnb; form = 0;
                            } else { snprintf(mnb, sizeof mnb, "v%s", n); mn = mnb; }
                        }
                    }
                }
            } else if (map == 3) {
                const char *ov = E3OVR[eW][pp][opc];
                if (opc == 0xF0 && pp == 3 && !LL && !eb && !aaa && !ez) { mn = "rorx"; form = 32; rsz = eW ? 8 : 4; }
                else if (ov && *ov) { mn = ov;
                    form = (opc == 0x66 || opc == 0x67) ? 21
                         : (opc == 0xC2 || (opc >= 0x1E && opc <= 0x1F) ||
                            (opc >= 0x3E && opc <= 0x3F)) ? 16
                         : (opc >= 0x70 && opc <= 0x73) ? 3
                         : (opc >= 0x50 && opc <= 0x53) ? 3
                         : (opc == 0x27 || opc == 0x57) ? 3
                         : (opc == 0x0A || opc == 0x0B) ? (mn_is_scalar(ov) ? 3 : 4)
                         : (opc == 0x05 || opc == 0x08 || opc == 0x09 || opc == 0x26 || opc == 0x56) ? 4 : 3;
                    if (pp == 0 && LL && opc == 0x67) mn = NULL;
                    if (pp == 0 && LL && opc == 0x0A && !(mod3 && eb)) mn = NULL; /* vrndscalesh: LL encodes rounding under b=1 */
                    if (opc == 0x42 && eW) mn = NULL; }
                else if (ov && !LL) { }
                else if (pp != 1) { }
                else if (0 && ((opc >= 0x5C && opc <= 0x5F) || (opc >= 0x68 && opc <= 0x6F) ||
                    (opc >= 0x78 && opc <= 0x7F))) { /* FMA4: VEX-only, dropped in EVEX */
                    const char *stem = opc < 0x68 ? (opc < 0x5E ? "fmaddsub" : "fmsubadd")
                        : opc < 0x70 ? ((opc & 0xFC) == 0x68 ? "fmadd" : "fmsub")
                        : ((opc & 0xFC) == 0x78 ? "fnmadd" : "fnmsub");
                    const char *suf = opc < 0x68 ? ((opc & 1) ? "pd" : "ps")
                        : (opc & 3) == 0 ? "ps" : (opc & 3) == 1 ? "pd" : (opc & 3) == 2 ? "ss" : "sd";
                    snprintf(mnb, sizeof mnb, "v%s%s", stem, suf);
                    mn = mnb; form = 3;
                } else {
                    const char *n = map3a_name(opc, eW, 1, &form);
                    if (!n && (opc == 0x18 || opc == 0x19 || opc == 0x1A || opc == 0x1B || opc == 0x23 ||
                               opc == 0x38 || opc == 0x39 || opc == 0x3A || opc == 0x3B || opc == 0x43)) {
                        n = "insert";
                        form = (opc == 0x19 || opc == 0x1B || opc == 0x39 || opc == 0x3B) ? 10 : 3;
                    }
                    if (n && (opc == 0x02 || opc == 0x0C || opc == 0x0D || opc == 0x0E || opc == 0x40 || opc == 0x41 ||
                              opc == 0x48 || opc == 0x49 || opc == 0x4A || opc == 0x4B || opc == 0x4C ||
                              (opc >= 0x5C && opc <= 0x5F) || (opc >= 0x68 && opc <= 0x6F) ||
                              (opc >= 0x78 && opc <= 0x7F))) n = NULL; /* dropped in EVEX */
                    if (n && opc == 0x05 && !eW) n = NULL;
                    if (n && opc == 0x05) form = 4; /* vpermilpd: 2-op + imm */
                    if (n && (opc == 0x08 || opc == 0x0A || opc == 0x0F) && eW) n = NULL;
                    if (n && (opc == 0x09 || opc == 0x0B) && !eW) n = NULL;
                    if (n && (opc == 0x06 || opc == 0x07 || opc == 0x46)) n = NULL; /* dropped in EVEX */
                    if (n && (opc == 0x00 || opc == 0x01 || opc == 0x18 || opc == 0x19 || opc == 0x23 ||
                              opc == 0x38 || opc == 0x39 || opc == 0x43) && LL == 0) n = NULL;
                    if (n && opc == 0x42 && eW) n = NULL;
                    if (n && (opc == 0x1A || opc == 0x1B || opc == 0x3A || opc == 0x3B) && LL != 2) n = NULL;
                    if (n && LL >= 1 && (opc == 0x14 || opc == 0x15 || opc == 0x16 || opc == 0x17 || opc == 0x20 ||
                                    opc == 0x21 || opc == 0x22 || opc == 0x41 || opc == 0xDF ||
                                    (opc >= 0x60 && opc <= 0x63))) n = NULL;
                    if (n) {
                        const char *en2 = NULL;
                        if (opc == 0x18) en2 = eW ? "vinsertf64x2" : "vinsertf32x4";
                        else if (opc == 0x19) en2 = eW ? "vextractf64x2" : "vextractf32x4";
                        else if (opc == 0x1A) en2 = eW ? "vinsertf64x4" : "vinsertf32x8";
                        else if (opc == 0x1B) en2 = eW ? "vextractf64x4" : "vextractf32x8";
                        else if (opc == 0x23) en2 = eW ? "vshuff64x2" : "vshuff32x4";
                        else if (opc == 0x43) en2 = eW ? "vshufi64x2" : "vshufi32x4";
                        else if (opc == 0x38) en2 = eW ? "vinserti64x2" : "vinserti32x4";
                        else if (opc == 0x39) en2 = eW ? "vextracti64x2" : "vextracti32x4";
                        else if (opc == 0x3A) en2 = eW ? "vinserti64x4" : "vinserti32x8";
                        else if (opc == 0x3B) en2 = eW ? "vextracti64x4" : "vextracti32x8";
                        else if (opc == 0x16) en2 = eW ? "vpextrq" : "vpextrd";
                        if (en2) mn = en2;
                        else { snprintf(mnb, sizeof mnb, "v%s", n); mn = mnb; }
                        if (opc == 0x20) { form = 22; rsz = 4; } /* vpinsrb: GP src */
                        else if (opc == 0x22) { form = 22; rsz = eW ? 8 : 4; } /* vpinsrd/q */
                        else if (opc >= 0x14 && opc <= 0x17) { form = 23; rsz = (opc == 0x16) ? (eW ? 8 : 4) : 4; } /* vpextr*: GP dest */
                    }
                }
            }
        }
        if (mn && vsib_idx_ll < 0 && form != 2 && form != 3 && form != 7 && form != 13 && form != 14 && form != 16 && form != 18 && form != 22 && form != 28 && form != 29 && form != 46 &&
            (vvvv != 15 || ((P2 >> 3) & 1) == 0)) {
            mn = NULL; fail_full = 1; /* unused EVEX.vvvv+V' must be all-ones on 2-operand forms; reference rejects after ModRM */
        }
        if (mn && aaa && evex_nomask(map, pp, eW, opc)) mn = NULL; /* writemask rejected on this form */
        if (mn && eb && !mod3 && map == 1 && (opc == 0x10 || opc == 0x11 || opc == 0x28 || opc == 0x29))
            mn = NULL; /* broadcast bit not allowed on full-vector moves */
        if (mn && eb && !evex_b1_ok(map, pp, eW, LL, mod3, opc)) {
            /* scalar non-move broadcast-to-mem failures consume full ModRM in the reference decoder */
            if (!mod3 && mn_is_scalar(mn) && strncmp(mn, "vmov", 4) != 0) fail_full = 1;
            mn = NULL; /* EVEX.b broadcast/rounding not allowed on this form */
        }
        if (mn && map == 2 && pp == 1 && LL != 2 && !(mod3 && eb) && (opc == 0xC8 || opc == 0xCA || opc == 0xCC))
            mn = NULL; /* vexp2/vrcp28/vrsqrt28 packed: 512-bit only (assembler-verified; objdump lenient at LL0) */
        if (mn && map == 2 && pp == 1 && LL == 2 && !eW && (opc == 0x10 || opc == 0x11 || opc == 0x12 ||
            opc == 0x70 || opc == 0x72 || opc == 0x83 || opc == 0xB4 || opc == 0xB5))
            mn = NULL; /* BW-subset W0 forms: no 512-bit encodings */
        if (mn && map == 2 && pp == 1 && !eW && (opc == 0x11 || opc == 0x12 || opc == 0x70 || opc == 0x72))
            mn = NULL;
        if (mn && map == 2 && pp == 1 && eW && !LL && (opc == 0x16 || opc == 0x36))
            mn = NULL; /* vpermpd/vpermq need LL>=1 */
        int scalar_mn = mn && mn_is_scalar(mn);
        int ebits = eW ? 64 : 32;
        if (map == 1 && pp == 0) ebits = 32;
        else if (map == 1 && pp == 1) {
            size_t ml = mn ? strlen(mn) : 0;
            int fp_pk = ml >= 2 && mn[ml - 2] == 'p' && (mn[ml - 1] == 's' || mn[ml - 1] == 'd');
            ebits = fp_pk ? 64 : (eW ? 64 : 32);
        }
        if (mn && (strstr(mn, "qq2") || strstr(mn, "pd2u") || strstr(mn, "pd2d"))) ebits = 64;
        if (mn && (strstr(mn, "2bf8") || strstr(mn, "2bf16") || strstr(mn, "ph2"))) ebits = 16;
        if (mn && map == 2 && opc == 0x72) ebits = 32; /* vcvtne*2bf16 broadcast src element is ps dword */
        if (mn && map == 3 && (strstr(mn, "bf16") ||
            (strlen(mn) >= 2 && mn[strlen(mn) - 1] == 'h' && mn[strlen(mn) - 2] == 'p'))) ebits = 16; /* FP16/BF16 map3 elements */
        if (mn && map == 2 && (opc == 0x29 || opc == 0x37) && pp == 1) form = 16; /* vpcmpeqq/gtq: k dest */
        if (mn && map == 2 && pp == 1 && ((opc >= 0x20 && opc <= 0x25) || (opc >= 0x30 && opc <= 0x35)))
            form = 0; /* vpmovsx/zx extend loads: 2-operand */
        {
            int dscale = 16 << LL; /* full-vector tuple; disp8*N compressed displacement */
            if (eb) dscale = ebits / 8;
            else if (map == 1 && pp >= 2 && (opc == 0x2C || opc == 0x2D || opc == 0x78 || opc == 0x79))
                dscale = pp == 3 ? 8 : 4; /* vcvt ss/sd2si: mem size by pp, not W */
            else if (map == 2 && pp == 3 && (opc == 0x9A || opc == 0x9B || opc == 0xAA || opc == 0xAB))
                dscale = 16; /* v4fmadd*: xmmword mem tuple */
            else if (scalar_mn) {
                size_t mnl = strlen(mn);
                dscale = (mnl >= 2 && mn[mnl - 1] == 'h') ? 2 : (eW ? 8 : 4); /* sh scalar: 2 bytes */
            }
            else if (map == 2 && pp == 1 && ((opc >= 0x20 && opc <= 0x25) || (opc >= 0x30 && opc <= 0x35))) {
                /* vpmovsx/zx extend loads: mem holds narrower elements */
                static const int8_t ESRC[6] = { 1, 1, 1, 2, 2, 4 }, EDST[6] = { 2, 4, 8, 4, 8, 8 };
                int ci = opc & 0x0F;
                dscale = ((16 << LL) / EDST[ci]) * ESRC[ci];
            }
            else if (map == 2 && pp == 1 && opc == 0x13) dscale = 8 << LL; /* vcvtph2ps */
            else if (map == 3 && opc == 0x1D) dscale = 8 << LL; /* vcvtps2ph */
            else if (map == 2 && pp == 2 && ((opc >= 0x10 && opc <= 0x15) || (opc >= 0x20 && opc <= 0x25) ||
                     (opc >= 0x30 && opc <= 0x35))) { /* vpmov down-convert stores */
                static const int8_t SRC[6] = { 2, 4, 8, 4, 8, 8 }, DST[6] = { 1, 1, 1, 2, 2, 4 };
                int ci = opc & 0x0F;
                dscale = ((16 << LL) / SRC[ci]) * DST[ci];
            }
            else if (map == 1 && opc == 0x5A && pp == 0) dscale = 8 << LL; /* vcvtps2pd: half mem */
            else if (map == 1 && opc == 0x5A && pp >= 2) dscale = eW ? 8 : 4; /* scalar converts */
            else if (map == 3 && (opc == 0x18 || opc == 0x19 || opc == 0x38 || opc == 0x39)) dscale = 16;
            else if (map == 3 && (opc == 0x1A || opc == 0x1B || opc == 0x3A || opc == 0x3B)) dscale = 32;
            else if (map == 3 && opc == 0x16) dscale = eW ? 8 : 4; /* vpextrd/q */
            else if (map == 2 && pp == 1 && opc == 0x18) dscale = eW ? 8 : 4; /* vbroadcastss/f32x2 */
            else if (map == 2 && pp == 1 && opc == 0x19) dscale = 8; /* vbroadcastsd/f64x2 */
            else if (map == 2 && pp == 1 && opc == 0x78) dscale = 1; /* vpbroadcastb */
            else if (map == 2 && pp == 1 && opc == 0x79) dscale = 2; /* vpbroadcastw */
            else if (map == 2 && pp == 1 && opc == 0x58) dscale = eW ? 8 : 4; /* vpbroadcastd/q */
            else if (map == 2 && pp == 1 && opc == 0x59) dscale = 8; /* vpbroadcastq */
            else if (map == 1 && pp == 1 && !eW && opc >= 0x78 && opc <= 0x7B) dscale = 8 << LL; /* vcvtps2qq/uqq: half mem */
            else if (map == 1 && (opc == 0xD1 || opc == 0xD2 || opc == 0xD3 || opc == 0xE1 || opc == 0xE2 ||
                                  opc == 0xF1 || opc == 0xF2 || opc == 0xF3)) dscale = 16; /* shift count xmmword */
            else if (map == 2 && pp == 1 && (opc == 0x1A || opc == 0x5A)) dscale = 16; /* vbroadcastf/i32x4,64x2 */
            else if (map == 2 && pp == 1 && opc == 0x62) dscale = eW ? 2 : 1; /* vpexpandb/w */
            else if (map == 2 && pp == 1 && (opc == 0x88 || opc == 0x89)) dscale = eW ? 8 : 4; /* expand ps/pd/d/q */
            else if (pp >= 2 && map == 1 &&
                     (opc == 0x10 || opc == 0x11 || opc == 0x2A || opc == 0x2C || opc == 0x2D ||
                      opc == 0x2E || opc == 0x2F || opc == 0x51 || opc == 0x52 || opc == 0x53 ||
                      opc == 0x58 || opc == 0x59 || opc == 0x5A || opc == 0x5C || opc == 0x5D ||
                      opc == 0x5E || opc == 0x5F || opc == 0xC2)) dscale = eW ? 8 : 4; /* scalar */
            else if (map == 2 && pp == 1 && opc >= 0xE0 && opc <= 0xEF) dscale = 1; /* cmpccxadd: unscaled disp8 */
            else if (map == 2 && ((opc == 0xF2 && (pp == 0 || (pp == 1 && eW))) ||
                     (opc == 0xF5 && (pp != 1 || eW)) || (opc == 0xF6 && pp == 3) || opc == 0xF7))
                dscale = 1; /* EVEX BMI2 GP forms: unscaled disp8 */
            else if (map == 2 && pp == 1 && opc == 0x63) dscale = eW ? 2 : 1; /* vpcompressb/w: element tuple */
            else if (map == 2 && pp == 1 && (opc == 0x8A || opc == 0x8B)) dscale = eW ? 8 : 4; /* vcompressps/pd, vpcompressd/q: element tuple */
            else if (map == 2 && pp == 1 && (opc == 0x1B || opc == 0x5B)) dscale = 8 << LL; /* vbroadcastf/i32x8: half-tuple mem */
            else if (map == 2 && pp == 3 && (opc == 0x52 || opc == 0x53)) dscale = 16; /* vp4dpwssd/s: xmmword mem */
            else if (map == 1 && ((pp <= 1 && (opc == 0x12 || opc == 0x13 || opc == 0x16 || opc == 0x17)) ||
                     (pp == 3 && opc == 0x12 && !LL))) dscale = 8; /* vmovlps/hps/lpd/hpd, vmovddup xmm: m64 mem */
            else if (map == 1 && ((pp == 1 && (opc == 0x6E || opc == 0x7E || opc == 0xD6)) ||
                     (pp == 2 && opc == 0x7E))) dscale = eW ? 8 : 4; /* vmovd/q: dword/qword mem */
            else if (map == 1 && pp == 1 && opc == 0xC4) dscale = 2; /* vpinsrw: word mem */
            else if (map == 1 && pp == 2 && !eW && (opc == 0x7A || opc == 0xE6)) dscale = 8 << LL; /* vcvtudq2pd/vcvtdq2pd: half mem (W1 qq2pd is full) */
            else if (map == 3 && pp == 1 && opc == 0x14) dscale = 1; /* vpextrb: byte mem */
            else if (map == 3 && pp == 1 && opc == 0x15) dscale = 2; /* vpextrw */
            else if (map == 3 && pp == 1 && opc == 0x17) dscale = 4; /* vextractps */
            else if (map == 3 && pp == 1 && opc == 0x20) dscale = 1; /* vpinsrb */
            else if (map == 3 && pp == 1 && opc == 0x21) dscale = 4; /* vinsertps */
            else if (map == 3 && pp == 1 && opc == 0x22) dscale = eW ? 8 : 4; /* vpinsrd/q */
            else if (map == 1 && opc >= 0x90 && opc <= 0x91) dscale = 1; /* kmov mem: unscaled disp8 */
            else if (map == 2 && pp <= 1 && opc == 0x49) dscale = 1; /* tilecfg: unscaled disp8 */
            else if (map == 3 && pp == 3 && opc == 0xF0) dscale = 1; /* rorx: unscaled disp8 */
            if (vsib_idx_ll >= 0) {
                int vl = parse_modrm_vsib(d, len, q, synth, addr67, P0, P2, vsib_idx_ll, eW ? 8 : 4, rm, sizeof rm, &regf);
                has_rip = false; rip_disp = 0;
                if (vl >= 0) seg_prefix_mem(rm, sizeof rm);
                L = (vl < 0) ? -1 : (int)(q - off) + vl;
            } else
            L = x86_len_modrm_hi(d, len, off, q, synth, addr67, rsz, isz, rm, sizeof rm,
                                 &regf, &rip_disp, &has_rip, &imm,
                                 (P0 >> 3) & 1, ((P1 >> 2) & 1) == 0, dscale);
        }
        if (L < 0 && !mn && !fail_full) L = (int)(opc_end - off) - (map == 0 ? 1 : 0); /* truncated ModRM on rejected form: opcode-stage length known */
        if (L < 0) { fallback_db(o, d, len, off); return 1; }
        if (!mn && map == 2 && opc == 0x49 && !eW && !LL && pp <= 1 && !eb && !aaa)
            fail_full = 1; /* EVEX tilecfg entries keyed on (pp,W,LL,b,aaa); operand constraint fails after ModRM */
        if (!mn) { /* rejection length: prefix+opcode (no ModRM), minus opcode when mm==0; full length for fail_full gate classes */
            int fl = fail_full ? L : (int)(opc_end - off) - (map == 0 ? 1 : 0);
            if (fl < 1) fl = 1;
            o->len = fl; o->valid = false;
            snprintf(o->mnemonic, sizeof o->mnemonic, "db");
            db_bytes(o, d, fl, off);
            set_text(o);
            return fl;
        }
        if (((map == 1 && opc == 0xC2) || (map == 3 && (opc == 0xC2 || (opc >= 0x1E && opc <= 0x1F) || (opc >= 0x3E && opc <= 0x3F))))) {
            unsigned pi = imm & 0xFFu;
            char mtmp[32];
            if (map == 3 && opc != 0xC2) { /* integer predicates: 3/7 print as base+imm */
                static const char *const PREDI[8] = {"eq","lt","le",NULL,"neq","nlt","nle",NULL};
                if (pi < 8 && PREDI[pi]) { snprintf(mtmp, sizeof mtmp, "%s", mn + 5); snprintf(mnb, sizeof mnb, "vpcmp%s%s", PREDI[pi], mtmp); mn = mnb; }
            } else if (pi < 32) {
                static const char *const PREDF[32] = {"eq","lt","le","unord","neq","nlt","nle","ord","eq_uq","nge","ngt","false","neq_oq","ge","gt","true","eq_os","lt_oq","le_oq","unord_s","neq_us","nlt_uq","nle_uq","ord_s","eq_us","nge_uq","ngt_uq","false_os","neq_os","ge_oq","gt_oq","true_us"};
                snprintf(mtmp, sizeof mtmp, "%s", mn + 4);
                snprintf(mnb, sizeof mnb, "vcmp%s%s", PREDF[pi], mtmp);
                mn = mnb;
            }
        }
        {
            int dest5 = (regf & 15) | (((P0 >> 4) & 1) ? 0 : 16);
            int src1 = ((~vvvv) & 15) | (((P2 >> 3) & 1) ? 0 : 16);
            int scalar = (scalar_mn && !(map == 2 && (opc == 0x18 || opc == 0x19 || opc == 0x58 || opc == 0x59))) || (pp >= 2 && map == 1 &&
                (opc == 0x10 || opc == 0x11 || opc == 0x2A || opc == 0x2C || opc == 0x2D ||
                 opc == 0x2E || opc == 0x2F || opc == 0x51 || opc == 0x52 || opc == 0x53 ||
                 opc == 0x58 || opc == 0x59 || opc == 0x5A || opc == 0x5C || opc == 0x5D ||
                 opc == 0x5E || opc == 0x5F || opc == 0xC2));
            const char *vp = scalar ? "xmm" : VECP[LL < 3 ? LL : 2];
            /* Operand size classes: converts/extends shrink dest or src vector. */
            int destLL = LL, srcLL = LL;
            if (mod3 && eb && !scalar) { /* static rounding: L'L selects mode, widths fixed 512b (half converts decrement below) */
                destLL = 2; srcLL = 2;
                vp = "zmm";
            }
            if (mn) {
                if (strstr(mn, "pd2ud") || strstr(mn, "pd2d") || strstr(mn, "qq2ps") ||
                    !strncmp(mn, "vcvtph2bf8", 10) || strstr(mn, "biasph2bf8") ||
                    strstr(mn, "neps2bf16") || strstr(mn, "pd2ps")) destLL--;
                if (strstr(mn, "ps2uqq") || strstr(mn, "ps2qq") ||
                    strstr(mn, "ph2ps") || strstr(mn, "dq2pd") ||
                    strstr(mn, "ps2pd")) srcLL--;
            }
            if (map == 2 && pp == 1 && ((opc >= 0x20 && opc <= 0x25) || (opc >= 0x30 && opc <= 0x35))) {
                static const int8_t SH[6] = { 1, 2, 3, 1, 2, 1 };
                srcLL -= SH[opc & 0x0F];
            }
            if (map == 2 && pp == 2 && ((opc >= 0x10 && opc <= 0x15) || (opc >= 0x20 && opc <= 0x25) ||
                                        (opc >= 0x30 && opc <= 0x35))) {
                static const int8_t SH2[6] = { 1, 2, 3, 1, 2, 1 };
                destLL -= SH2[opc & 0x0F];
            }
            if (map == 3 && opc == 0x1D) destLL--; /* vcvtps2ph dest lane */
            if (map == 2 && pp == 1 && (opc == 0x93 || opc == 0xA3) && !eW) destLL--; /* vgather/scatterqps: data width is LL-1 */
            if (map == 3 && (opc == 0x18 || opc == 0x19 || opc == 0x38 || opc == 0x39)) {
                if (form == 10) destLL = 0; else srcLL = 0;
            }
            if (map == 3 && (opc == 0x1A || opc == 0x1B || opc == 0x3A || opc == 0x3B)) {
                if (form == 10) destLL = 1; else srcLL = 1;
            }
            int srcLLraw = srcLL;
            if (destLL < 0) destLL = 0;
            if (srcLL < 0) srcLL = 0;
            if (destLL > 2) destLL = 2;
            if (srcLL > 2) srcLL = 2;
            const char *vpd = scalar ? "xmm" : ((form == 1 || form == 10 || (map == 3 && opc == 0x1D)) ? vp : VECP[destLL]);
            size_t cur;
            if (form == 16 || form == 17 || form == 21)
                snprintf(dst, sizeof dst, "k%d", (map == 2 && opc == 0x68) ? (regf & 6) : (regf & 7));
            else
                snprintf(dst, sizeof dst, "%s%d", vpd, dest5);
            int mask_rm = (form == 1 || form == 9 || form == 10 || form == 12 || form == 14 || form == 52);
            if (!mask_rm) {
                cur = strlen(dst);
                if (aaa) snprintf(dst + cur, sizeof dst - cur, "{k%u}", aaa);
                cur = strlen(dst);
                if (ez) snprintf(dst + cur, sizeof dst - cur, "{z}");
            }
            {
                char sr1m[40];
                size_t c2;
                snprintf(sr1, sizeof sr1, "%s%d", vp, src1);
                snprintf(sr1m, sizeof sr1m, "%s", sr1);
                c2 = strlen(sr1m);
                if (aaa) snprintf(sr1m + c2, sizeof sr1m - c2, "{k%u}", aaa);
                c2 = strlen(sr1m);
                if (ez) snprintf(sr1m + c2, sizeof sr1m - c2, "{z}");
                if (form == 13) snprintf(sr1, sizeof sr1, "%s", sr1m);
            }
            if (mod3 && form != 7 && form != 8 && form != 9 && form != 22 && form != 23 && form != 24) {
                const char *rmp = scalar ? "xmm" : VECP[((form == 1 || form == 10 || (map == 3 && opc == 0x1D))) ? destLL : srcLL];
                if (map == 1 && (opc == 0xD1 || opc == 0xD2 || opc == 0xD3 || opc == 0xE1 || opc == 0xE2 ||
                                 opc == 0xF1 || opc == 0xF2 || opc == 0xF3)) rmp = "xmm"; /* shift count */
                if (map == 2 && (opc == 0x18 || opc == 0x19 || opc == 0x58 || opc == 0x59 ||
                                 (pp == 1 && (opc == 0x78 || opc == 0x79)))) rmp = "xmm"; /* broadcast from reg */
                snprintf(rm, sizeof rm, "%s%d", rmp,
                         (d[q] & 7) | ((synth & 1) ? 8 : 0) |
                         ((((P0 >> 3) & 1) || !((P0 >> 6) & 1)) ? 16 : 0));
            }
            if (mask_rm) {
                cur = strlen(rm);
                if (aaa) snprintf(rm + cur, sizeof rm - cur, "{k%u}", aaa);
                cur = strlen(rm);
                if (ez) snprintf(rm + cur, sizeof rm - cur, "{z}");
            }
            if (eb && !mod3 && form != 1 && form != 14) {
                int srcbytes = srcLLraw < 0 ? (8 << LL) : (16 << srcLLraw);
                unsigned cnt = (unsigned)(srcbytes * 8) / (unsigned)ebits;
                if (map == 1 && pp >= 2) cnt = 0;
                if (cnt) {
                    cur = strlen(rm);
                    snprintf(rm + cur, sizeof rm - cur, "{1to%u}", cnt);
                }
            }
            char gpd[16], gps[16], gpr[16];
            fmt_gpreg5(gpd, sizeof gpd, dest5, rsz);
            fmt_gpreg5(gps, sizeof gps, src1, rsz);
            fmt_gpreg5(gpr, sizeof gpr, (d[q] & 7) | ((synth & 1) ? 8 : 0) | ((((P0 >> 3) & 1) || !((P0 >> 6) & 1)) ? 16 : 0), rsz);
            (void)gpd; (void)gps; (void)gpr;
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
            switch (form) {
                case 1: snprintf(o->operands, sizeof o->operands, "%s, %s", rm, dst); break;
                case 2: case 7: snprintf(o->operands, sizeof o->operands, "%s, %s, %s", dst, sr1, rm); break;
                case 3:
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s, 0x%x", dst, sr1, rm, imm & 0xFFu);
                    break;
                case 4: snprintf(o->operands, sizeof o->operands, "%s, %s, 0x%x", dst, rm, imm & 0xFFu); break;
                case 5: snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(regf, eW ? 8 : 4, synth != 0), rm); break;
                case 6: snprintf(o->operands, sizeof o->operands, "%s, %s, 0x%x", reg_name(regf, 4, synth != 0), rm, imm & 0xFFu); break;
                case 9: snprintf(o->operands, sizeof o->operands, "%s, %s", rm, dst); break;
                case 10: case 12: snprintf(o->operands, sizeof o->operands, "%s, %s, 0x%x", rm, dst, imm & 0xFFu); break;
                case 13: snprintf(o->operands, sizeof o->operands, "%s, %s, 0x%x", sr1, rm, imm & 0xFFu); break;
                case 14: snprintf(o->operands, sizeof o->operands, "%s, %s, %s", rm, sr1, dst); break;
                case 16: {
                    unsigned pi = imm & 0xFFu;
                    int iscmp = opc == 0xC2 || (map == 3 && ((opc >= 0x1E && opc <= 0x1F) || (opc >= 0x3E && opc <= 0x3F)));
                    int baked = iscmp && ((map == 3 && opc != 0xC2) ? (pi < 8 && pi != 3 && pi != 7) : (pi < 32));
                    if (iscmp && !baked)
                        snprintf(o->operands, sizeof o->operands, "%s, %s, %s, 0x%x", dst, sr1, rm, imm & 0xFFu);
                    else
                        snprintf(o->operands, sizeof o->operands, "%s, %s, %s", dst, sr1, rm);
                    break; }
                case 21: snprintf(o->operands, sizeof o->operands, "%s, %s, 0x%x", dst, rm, imm & 0xFFu); break;
                case 22: snprintf(o->operands, sizeof o->operands, "%s, %s, %s, 0x%x", dst, sr1, rm, imm & 0xFFu); break;
                case 23: snprintf(o->operands, sizeof o->operands, "%s, %s, 0x%x", rm, dst, imm & 0xFFu); break;
                case 24: {
                    char kb[8];
                    if (mod3) snprintf(kb, sizeof kb, "k%u", ((d[q] & 7) | ((synth & 1) ? 8 : 0)) & 7);
                    snprintf(o->operands, sizeof o->operands, "%s, %s", dst, mod3 ? kb : rm);
                    break;
                }
                case 25: snprintf(o->operands, sizeof o->operands, "%s, %s", rm, dst); break;
                case 17: snprintf(o->operands, sizeof o->operands, "%s, %s", dst, rm); break;
                case 18: snprintf(o->operands, sizeof o->operands, "%s, %s, %s", rm, gpd, gps); break;
                case 28: snprintf(o->operands, sizeof o->operands, "%s, %s, %s", gpd, gps, mod3 ? gpr : rm); break;
                case 29: snprintf(o->operands, sizeof o->operands, "%s, %s, %s", gpd, mod3 ? gpr : rm, gps); break;
                case 46: snprintf(o->operands, sizeof o->operands, "%s, tmm%u, %s", dst, (unsigned)(d[q] & 7), gps); break;
                case 32: snprintf(o->operands, sizeof o->operands, "%s, %s, 0x%x", gpd, mod3 ? gpr : rm, imm & 0xFFu); break;
                case 47: { char kb[8]; if (mod3) snprintf(kb, sizeof kb, "k%u", ((d[q] & 7) | ((synth & 1) ? 8 : 0)) & 7); snprintf(o->operands, sizeof o->operands, "k%u, %s", regf & 7, mod3 ? kb : rm); break; }
                case 48: snprintf(o->operands, sizeof o->operands, "%s, k%u", rm, regf & 7); break;
                case 49: snprintf(o->operands, sizeof o->operands, "k%u, %s", regf & 7, gpr); break;
                case 50: snprintf(o->operands, sizeof o->operands, "%s, k%u", gpd, ((d[q] & 7) | ((synth & 1) ? 8 : 0)) & 7); break;
                case 51: snprintf(o->operands, sizeof o->operands, "%s", rm); break;
                case 52: snprintf(o->operands, sizeof o->operands, "%s, %s%d", rm, VECP[destLL], dest5); break;
                default: snprintf(o->operands, sizeof o->operands, "%s, %s", dst, rm); break;
            }
            if (mod3 && eb) { /* SAE/rounding decoration (form survived EVEX.b gate) */
                static const char *const SAE_M[4] = { "rn", "rd", "ru", "rz" };
                char dec[16];
                size_t cur = strlen(o->operands), dl;
                char *ip = NULL, *s = o->operands;
                if (evex_sae_plain(map, pp, eW, opc)) snprintf(dec, sizeof dec, ", {sae}");
                else snprintf(dec, sizeof dec, ", {%s-sae}", SAE_M[LL & 3]);
                dl = strlen(dec);
                /* decoration follows the last vector-register operand */
                while ((s = strstr(s, "mm")) != NULL) {
                    if (s > o->operands && (s[-1] == 'x' || s[-1] == 'y' || s[-1] == 'z') &&
                        s[2] >= '0' && s[2] <= '9') {
                        char *e = s + 2;
                        while (*e >= '0' && *e <= '9') e++;
                        ip = e;
                    }
                    s += 2;
                }
                if (ip && cur + dl < sizeof o->operands) {
                    memmove(ip + dl, ip, strlen(ip) + 1);
                    memcpy(ip, dec, dl);
                } else snprintf(o->operands + cur, sizeof o->operands - cur, "%s", dec);
            }
        }
        goto done;
    }
    /* 0x60-0x61, 0x64-0x67 prefixes-as-opcodes, 0x82, 0x9A/0xEA far jumps
       (invalid in 64-bit), 0xD4-0xD6, 0xCE */
    fallback_db(o, d, len, off);
    return 1;

done:
    if (L < 1) L = 1;
    if (off + (size_t)L > len) L = (int)(len - off);
    o->len = L;
    if (has_rip) {
        char tb[32];
        fmt_hex(tb, sizeof tb, va + (uint64_t)L + rip_disp);
        o->has_ref = true; o->ref = va + (uint64_t)L + rip_disp;
        {
            size_t cur = strlen(o->operands);
            snprintf(o->operands + cur, sizeof o->operands - cur, " ; %s", tb);
        }
    }
    if (strcmp(o->mnemonic, "db") != 0) o->valid = true;
    set_text(o);
    return L;
}

/* ---------------- 0F escape map ---------------- */
static int decode_0f(const uint8_t *d, size_t len, size_t start, size_t p, int rex,
                     bool op66, bool addr67, bool f2, bool f3, uint64_t va, Insn *o) {
    int op2, L = 1, regf = 0, mc, opsz;
    bool has_rip = false;
    int64_t rip_disp = 0;
    char rm[96]; uint32_t imm = 0;
    char ib[32];
    int px = f2 ? 3 : f3 ? 2 : op66 ? 1 : 0; /* 0=none/ps 1=66/pd 2=F3/ss 3=F2/sd */
    memset(o, 0, sizeof *o);
    if (p >= len) { fallback_db(o, d, len, start); return 1; }
    op2 = d[p++];
    opsz = (rex & 8) ? 8 : (op66 ? 2 : 4);

    if (op2 == 0x38 || op2 == 0x3A) { /* three-byte SSE4/SSSE3/AES + crc32/movbe */
        int isz = (op2 == 0x3A) ? 1 : 0;
        int opc3, form = 0, rsz = 4, crc = 0;
        const char *mn = NULL;
        char xr[16];
        if (p >= len) { fallback_db(o, d, len, start); return 1; }
        opc3 = d[p++];
        if (op2 == 0x38 && px == 3 && (opc3 == 0xF0 || opc3 == 0xF1)) {
            mn = "crc32"; crc = 1;
            rsz = opc3 == 0xF0 ? 1 : (op66 ? 2 : ((rex & 8) ? 8 : 4));
        } else if (op2 == 0x38 && px <= 2 && opc3 == 0xF0 && p < len && ((d[p] >> 6) & 3) != 3) {
            mn = "movbe"; form = 8; rsz = (rex & 8) ? 8 : (op66 ? 2 : 4);
        } else if (op2 == 0x38 && px <= 2 && opc3 == 0xF1 && p < len && ((d[p] >> 6) & 3) != 3) {
            mn = "movbe"; form = 9; rsz = (rex & 8) ? 8 : (op66 ? 2 : 4);
        } else if (op2 == 0x38 && (opc3 == 0x8A || opc3 == 0x8B) && p < len && ((d[p] >> 6) & 3) != 3) {
            mn = "movrs"; form = 8; rsz = opc3 == 0x8A ? 1 : ((rex & 8) ? 8 : (op66 ? 2 : 4));
        } else if (op2 == 0x38 && opc3 == 0xF6) {
            mn = px == 0 ? ((rex & 8) ? "wrssq" : "wrssd") : px == 1 ? "adcx" : px == 3 ? ((rex & 8) ? "wrssq" : "wrssd") : "adox";
            form = 15;
            rsz = (rex & 8) ? 8 : 4; /* 66/F3 here are mandatory prefixes, not operand size */
            if ((px == 0 || px == 3) && !(p < len && ((d[p] >> 6) & 3) != 3)) mn = NULL;
        } else if (op2 == 0x38 && opc3 == 0xF9) { /* movdiri mem, r32/64 (pp ignored) */
            mn = "movdiri"; form = 16; rsz = (rex & 8) ? 8 : 4;
            if (p < len && ((d[p] >> 6) & 3) == 3) mn = NULL;
        } else if (op2 == 0x38 && opc3 == 0xF8) { /* movdir64b / enqcmd(s) / urdmsr / uwrmsr */
            int f8mod3 = p < len && ((d[p] >> 6) & 3) == 3;
            if (!f8mod3 && px == 1) { mn = "movdir64b"; form = 17; }
            else if (!f8mod3 && px == 3) { mn = "enqcmd"; form = 17; }
            else if (!f8mod3 && px == 2) { mn = "enqcmds"; form = 17; }
            else if (f8mod3 && px == 3) { mn = "urdmsr"; form = 17; }
            else if (f8mod3 && px == 2) { mn = "uwrmsr"; form = 17; }
            rsz = 64;
        } else if (op2 == 0x38 && opc3 == 0xF5 && px == 1) { /* wrussd/q mem, r32/64 */
            mn = (rex & 8) ? "wrussq" : "wrussd"; form = 16; rsz = (rex & 8) ? 8 : 4;
            if (p < len && ((d[p] >> 6) & 3) == 3) mn = NULL;
        } else if (op2 == 0x38 && opc3 == 0xFC) { /* aeskl aadd/aand/aor/axor mem, r32/64 */
            mn = px == 0 ? "aadd" : px == 1 ? "aand" : px == 3 ? "aor" : "axor";
            form = 16; rsz = (rex & 8) ? 8 : 4;
            if (p < len && ((d[p] >> 6) & 3) == 3) mn = NULL;
        } else if (op2 == 0x38 && (opc3 == 0x80 || opc3 == 0x81 || opc3 == 0x82) && px == 1) {
            mn = opc3 == 0x80 ? "invept" : opc3 == 0x81 ? "invvpid" : "invpcid";
            form = 17; rsz = 16;
            if (p < len && ((d[p] >> 6) & 3) == 3) mn = NULL;
        } else if (op2 == 0x38 && px == 2 && opc3 == 0xD8) { /* aesencwide128kl mem */
            mn = "aesencwide128kl"; form = 18; rsz = 16;
            if (p < len && ((d[p] >> 6) & 3) == 3) mn = NULL;
        } else if (op2 == 0x38 && px == 2 && opc3 >= 0xDC && opc3 <= 0xDF) {
            int f38mod3 = p < len && ((d[p] >> 6) & 3) == 3;
            if (opc3 == 0xDC && f38mod3) { mn = "loadiwkey"; form = 0; }
            else if (!f38mod3) {
                mn = opc3 == 0xDC ? "aesenc128kl" : opc3 == 0xDD ? "aesdec128kl" : opc3 == 0xDE ? "aesenc256kl" : "aesdec256kl";
                form = 0; rsz = 16;
            }
        } else if (op2 == 0x38 && px == 2 && (opc3 == 0xFA || opc3 == 0xFB)) {
            mn = opc3 == 0xFA ? "encodekey128" : "encodekey256";
            form = 19; rsz = 4; /* GP32 operands regardless of REX.W */
            if (!(p < len && ((d[p] >> 6) & 3) == 3)) mn = NULL;
        } else if (op2 == 0x38) {
            int vex_only = (opc3 >= 0x0C && opc3 <= 0x0F) || opc3 == 0x13 || opc3 == 0x18 ||
                opc3 == 0x1A || opc3 == 0x5A || (opc3 >= 0x2C && opc3 <= 0x2F) ||
                (opc3 >= 0x45 && opc3 <= 0x47) || opc3 == 0x58 || opc3 == 0x59 ||
                opc3 == 0x78 || opc3 == 0x79 || opc3 == 0x8C || opc3 == 0x8E ||
                opc3 == 0xD2 || opc3 == 0xD3 || opc3 == 0x16 || opc3 == 0x36 || opc3 == 0x19;
            if (!vex_only && (px == 1 || opc3 <= 0x0B ||
                    (opc3 >= 0x1C && opc3 <= 0x1E) || (opc3 >= 0xC8 && opc3 <= 0xCD)))
                mn = map38_name(opc3, (rex & 8) != 0, &form);
            if (mn && opc3 == 0x2A && p < len && ((d[p] >> 6) & 3) == 3) mn = NULL;
        } else if (op2 == 0x3A && opc3 == 0xF0 && px == 2 && p < len && ((d[p] >> 6) & 3) == 3 && ((d[p] >> 3) & 7) == 0) { /* hreset imm8 */
            mn = "hreset"; form = 20;
        } else {
            if (px == 1 || opc3 == 0x0F || opc3 == 0xCC) mn = map3a_name(opc3, (rex & 8) != 0, 0, &form);
            if (mn) {
                if (opc3 == 0x14) rsz = 4;
                else if (opc3 == 0x15) rsz = 4;
                else if (opc3 == 0x16) rsz = (rex & 8) ? 8 : 4;
                else if (opc3 == 0x17) rsz = 4;
                else if (opc3 == 0x20) { rsz = 4; form = 3; }
                else if (opc3 == 0x22) { rsz = (rex & 8) ? 8 : 4; form = 3; }
            }
        }
        L = x86_len_modrm(d, len, start, p, rex, addr67, rsz, isz, rm, sizeof rm,
                          &regf, &rip_disp, &has_rip, &imm);
        if (L < 0 && !mn) has_rip = false; /* truncated rejected form: fall through to opcode-stage db */
        else if (L < 0) { fallback_db(o, d, len, start); return 1; }
        if (!mn) { /* rejection length: escapes+opcode only (no ModRM) */
            int fl = (int)(p - start);
            o->len = fl; o->valid = false;
            snprintf(o->mnemonic, sizeof o->mnemonic, "db");
            db_bytes(o, d, fl, start);
            if (has_rip) { /* ref target from the would-be full instruction end */
                char tb[32]; size_t cur;
                fmt_hex(tb, sizeof tb, va + (uint64_t)L + rip_disp);
                o->has_ref = true; o->ref = va + (uint64_t)L + rip_disp;
                cur = strlen(o->operands);
                snprintf(o->operands + cur, sizeof o->operands - cur, " ; %s", tb);
            }
            set_text(o);
            return fl;
        }
        {
            const char *vreg = (px != 1 && ((op2 == 0x38 && (opc3 <= 0x0B || (opc3 >= 0x1C && opc3 <= 0x1E))) ||
                                            (op2 == 0x3A && opc3 == 0x0F))) ? "mm" : "xmm";
            if (((d[p] >> 6) & 3) == 3 && form != 7 && form != 8 && form != 9 && form != 10 && form != 15 && form != 16 && form != 17 && !crc &&
                !(form == 3 && (opc3 == 0x20 || opc3 == 0x22)))
                snprintf(rm, sizeof rm, "%s%d", vreg, (d[p] & 7) | ((vreg[0] == 'm' || (rex & 1) == 0) ? 0 : 8));
            snprintf(xr, sizeof xr, "%s%d", vreg, vreg[0] == 'm' ? (regf & 7) : (regf & 15));
        }
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
        if (form == 18)
            snprintf(o->operands, sizeof o->operands, "%s", rm);
        else if (form == 19)
            snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(regf, rsz, rex != 0), reg_name((d[p] & 7) | ((rex & 1) ? 8 : 0), rsz, rex != 0));
        else if (form == 16)
            snprintf(o->operands, sizeof o->operands, "%s, %s", rm, reg_name(regf, rsz, rex != 0));
        else if (form == 17) {
            if (((d[p] >> 6) & 3) == 3)
                snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(regf, 8, rex != 0), reg_name((d[p] & 7) | ((rex & 1) ? 8 : 0), 8, rex != 0));
            else
                snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(regf, 8, rex != 0), rm);
        }
        else if (form == 15) {
            if (px == 0 || px == 3) snprintf(o->operands, sizeof o->operands, "%s, %s", rm, reg_name(regf, rsz, rex != 0));
            else snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(regf, rsz, rex != 0), rm);
        }
        else if (crc)
            snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(regf, (rex & 8) ? 8 : 4, rex != 0), rm);
        else if (form == 8)
            snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(regf, rsz, rex != 0), rm);
        else if (form == 9)
            snprintf(o->operands, sizeof o->operands, "%s, %s", rm, reg_name(regf, rsz, rex != 0));
        else if (form == 10)
            snprintf(o->operands, sizeof o->operands, "%s, %s, 0x%x", rm, xr, imm & 0xFFu);
        else if (form == 20)
            snprintf(o->operands, sizeof o->operands, "0x%x", imm & 0xFFu);
        else if (form == 3 || form == 4)
            snprintf(o->operands, sizeof o->operands, "%s, %s, 0x%x", xr, rm, imm & 0xFFu);
        else
            snprintf(o->operands, sizeof o->operands, "%s, %s", xr, rm);
        if ((op2 == 0x38 && (opc3 == 0xCB || opc3 == 0x10 || opc3 == 0x14 || opc3 == 0x15)) ||
            (op2 == 0x3A && opc3 >= 0x4A && opc3 <= 0x4C)) {
            size_t cur = strlen(o->operands); /* implicit xmm0 operand */
            snprintf(o->operands + cur, sizeof o->operands - cur, ", xmm0");
        }
        o->len = L; o->valid = true;
        if (has_rip) {
            char tb[32]; size_t cur;
            fmt_hex(tb, sizeof tb, va + (uint64_t)L + rip_disp);
            o->has_ref = true; o->ref = va + (uint64_t)L + rip_disp;
            cur = strlen(o->operands);
            snprintf(o->operands + cur, sizeof o->operands - cur, " ; %s", tb);
        }
        set_text(o);
        return L;
    }
    if (op2 >= 0x80 && op2 <= 0x8F) { /* jcc rel32 */
        int32_t rel;
        if (p + 4 > len) { fallback_db(o, d, len, start); return 1; }
        rel = (int32_t)rd_le(d, len, p, 4);
        L = (int)(p + 4 - start);
        snprintf(o->mnemonic, sizeof o->mnemonic, "j%s", CCR[op2 & 15]);
        fmt_hex(ib, sizeof ib, va + (uint64_t)L + (int64_t)rel);
        snprintf(o->operands, sizeof o->operands, "%s", ib);
        o->is_branch = true; o->has_target = true;
        o->target = va + (uint64_t)L + (int64_t)rel;
        o->len = L; o->valid = true;
        set_text(o);
        return L;
    }
    if (op2 >= 0xC8 && op2 <= 0xCF) { /* bswap */
        int r = (op2 & 7) | ((rex & 1) ? 8 : 0);
        L = (int)(p - start);
        snprintf(o->mnemonic, sizeof o->mnemonic, "bswap");
        snprintf(o->operands, sizeof o->operands, "%s", reg_name(r, opsz, rex != 0));
        o->len = L; o->valid = true;
        set_text(o);
        return L;
    }
    if (op2 == 0x05) { L = (int)(p - start); snprintf(o->mnemonic, sizeof o->mnemonic, "syscall"); o->len = L; o->valid = true; set_text(o); return L; }
    if (op2 == 0x0B) { L = (int)(p - start); snprintf(o->mnemonic, sizeof o->mnemonic, "ud2"); o->len = L; o->valid = true; o->is_branch = true; set_text(o); return L; }
    if (op2 == 0x31) { L = (int)(p - start); snprintf(o->mnemonic, sizeof o->mnemonic, "rdtsc"); o->len = L; o->valid = true; set_text(o); return L; }
    if (op2 == 0xA2) { L = (int)(p - start); snprintf(o->mnemonic, sizeof o->mnemonic, "cpuid"); o->len = L; o->valid = true; set_text(o); return L; }
    /* remaining single-byte 0F opcodes (no modrm) */
    {
        static const struct { uint8_t op; const char *mn; bool branch; } SINGLES[] = {
            { 0x06, "clts", false }, { 0x07, "sysret", true }, { 0x08, "invd", false },
            { 0x09, "wbinvd", false }, { 0x0E, "femms", false }, { 0x30, "wrmsr", false },
            { 0x32, "rdmsr", false }, { 0x33, "rdpmc", false }, { 0x34, "sysenter", true },
            { 0x35, "sysexit", true }, { 0x37, "getsec", false }, { 0x77, "emms", false },
            { 0xAA, "rsm", false },
            { 0xA0, "push fs", false }, { 0xA1, "pop fs", false },
            { 0xA8, "push gs", false }, { 0xA9, "pop gs", false }
        };
        size_t si;
        for (si = 0; si < sizeof SINGLES / sizeof SINGLES[0]; si++) {
            if (op2 == SINGLES[si].op) {
                const char *sp;
                const char *mnx = SINGLES[si].mn;
                L = (int)(p - start);
                if (op2 == 0x09) { /* wbinvd (bare, or any prefix + REX.W) / wbnoinvd (F3) */
                    if (px == 2) mnx = "wbnoinvd";
                    else if (px != 0 && !(rex & 8)) {
                        o->len = L; o->valid = false;
                        snprintf(o->mnemonic, sizeof o->mnemonic, "db");
                        db_bytes(o, d, L, start);
                        set_text(o);
                        return L;
                    }
                } else if ((op2 == 0x07 || op2 == 0x35) && (rex & 8)) mnx = op2 == 0x07 ? "sysretq" : "sysexitq";
                sp = strchr(mnx, ' ');
                if (sp) {
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%.*s", (int)(sp - mnx), mnx);
                    snprintf(o->operands, sizeof o->operands, "%s", sp + 1);
                } else {
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mnx);
                }
                o->len = L; o->valid = true;
                if (SINGLES[si].branch) o->is_branch = true;
                set_text(o);
                return L;
            }
        }
    }
    if (op2 == 0x1F) { /* nop rm */
        L = x86_len_modrm(d, len, start, p, rex, addr67, opsz, 0, rm, sizeof rm,
                          &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "nop");
        snprintf(o->operands, sizeof o->operands, "%s", rm);
        o->len = L; o->valid = true;
        if (has_rip) { char tb[32]; size_t cur; fmt_hex(tb, sizeof tb, va + (uint64_t)L + rip_disp); cur = strlen(o->operands); snprintf(o->operands + cur, sizeof o->operands - cur, " ; %s", tb); o->has_ref = true; o->ref = va + (uint64_t)L + rip_disp; }
        set_text(o);
        return L;
    }
    if (op2 == 0xA3 || op2 == 0xAB || op2 == 0xB3 || op2 == 0xBB) { /* bt/bts/btr/btc */
        const char *mn = op2 == 0xA3 ? "bt" : op2 == 0xAB ? "bts" : op2 == 0xB3 ? "btr" : "btc";
        L = x86_len_modrm(d, len, start, p, rex, addr67, opsz, 0, rm, sizeof rm,
                          &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
        snprintf(o->operands, sizeof o->operands, "%s, %s", rm, reg_name(regf, opsz, rex != 0));
    } else if (op2 == 0xBA) { /* group 8 imm8 */
        static const char *const G8[8] = { "db","db","db","db","bt","bts","btr","btc" };
        L = x86_len_modrm(d, len, start, p, rex, addr67, opsz, 1, rm, sizeof rm,
                          &regf, &rip_disp, &has_rip, &imm);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", G8[regf & 7]);
        snprintf(o->operands, sizeof o->operands, "%s, 0x%02x", rm, imm);
        if ((regf & 7) < 4) o->valid = false;
    } else if (op2 >= 0x40 && op2 <= 0x4F) { /* cmovcc */
        L = x86_len_modrm(d, len, start, p, rex, addr67, opsz, 0, rm, sizeof rm,
                          &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "cmov%s", CCR[op2 & 15]);
        snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(regf, opsz, rex != 0), rm);
    } else if (op2 >= 0x90 && op2 <= 0x9F) { /* setcc rm8 */
        L = x86_len_modrm(d, len, start, p, rex, addr67, 1, 0, rm, sizeof rm,
                          &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "set%s", CCR[op2 & 15]);
        snprintf(o->operands, sizeof o->operands, "%s", rm);
    } else if (op2 == 0xAF) { /* imul r, rm */
        L = x86_len_modrm(d, len, start, p, rex, addr67, opsz, 0, rm, sizeof rm,
                          &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "imul");
        snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(regf, opsz, rex != 0), rm);
    } else if (op2 == 0xBE || op2 == 0xBF || op2 == 0xB6 || op2 == 0xB7) { /* movsx/movzx */
        int srcsz = (op2 == 0xBE || op2 == 0xB6) ? 1 : 2;
        L = x86_len_modrm(d, len, start, p, rex, addr67, srcsz, 0, rm, sizeof rm,
                          &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", (op2 == 0xBE || op2 == 0xBF) ? "movsx" : "movzx");
        snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(regf, opsz, rex != 0), rm);
    } else if (op2 == 0xC0 || op2 == 0xC1) { /* xadd */
        int rs = (op2 == 0xC0) ? 1 : opsz;
        L = x86_len_modrm(d, len, start, p, rex, addr67, rs, 0, rm, sizeof rm,
                          &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "xadd");
        snprintf(o->operands, sizeof o->operands, "%s, %s", rm, reg_name(regf, rs, rex != 0));
    } else if (op2 == 0x28 || op2 == 0x29 || op2 == 0x6F || op2 == 0x7F || op2 == 0xD6) { /* movaps/movdqa/movq (xmm) */
        char xr[16];
        mc = parse_modrm(d, len, p, rex, addr67, 4, rm, sizeof rm, &regf, &rip_disp, &has_rip);
        if (mc < 0) { fallback_db(o, d, len, start); return 1; }
        L = (int)(p + (size_t)mc - start);
        const char *vpr = "xmm", *vpx = "xmm";
        if (op2 == 0x6F || op2 == 0x7F) { if (px != 1 && px != 2) vpr = vpx = "mm"; }
        else if (op2 == 0xD6) { if (px == 2) vpr = "mm"; if (px == 3) vpx = "mm"; }
        if ((((d[p] >> 6) & 3) == 3)) /* register source is xmm, not gp */
            snprintf(rm, sizeof rm, "%s%d", vpr, (d[p] & 7) | ((vpr[0] == 'm' || (rex & 1) == 0) ? 0 : 8));
        snprintf(xr, sizeof xr, "%s%d", vpx, vpx[0] == 'm' ? (regf & 7) : (regf & 15));
        if (op2 == 0x28) { snprintf(o->mnemonic, sizeof o->mnemonic, "%s", px == 1 ? "movapd" : "movaps"); snprintf(o->operands, sizeof o->operands, "%s, %s", xr, rm); }
        else if (op2 == 0x29) { snprintf(o->mnemonic, sizeof o->mnemonic, "%s", px == 1 ? "movapd" : "movaps"); snprintf(o->operands, sizeof o->operands, "%s, %s", rm, xr); }
        else if (op2 == 0x6F) { snprintf(o->mnemonic, sizeof o->mnemonic, "%s", px == 1 ? "movdqa" : px == 2 ? "movdqu" : "movq"); snprintf(o->operands, sizeof o->operands, "%s, %s", xr, rm); }
        else if (op2 == 0x7F) { snprintf(o->mnemonic, sizeof o->mnemonic, "%s", px == 1 ? "movdqa" : px == 2 ? "movdqu" : "movq"); snprintf(o->operands, sizeof o->operands, "%s, %s", rm, xr); }
        else if (px == 0) { snprintf(o->mnemonic, sizeof o->mnemonic, "db"); snprintf(o->operands, sizeof o->operands, "%s, %s", rm, xr); }
        else if (px == 2) { snprintf(o->mnemonic, sizeof o->mnemonic, "%s", ((d[p] >> 6) & 3) == 3 ? "movq2dq" : "db"); snprintf(o->operands, sizeof o->operands, "%s, %s", xr, rm); }
        else if (px == 3) { snprintf(o->mnemonic, sizeof o->mnemonic, "%s", ((d[p] >> 6) & 3) == 3 ? "movdq2q" : "db"); snprintf(o->operands, sizeof o->operands, "%s, %s", xr, rm); }
        else { snprintf(o->mnemonic, sizeof o->mnemonic, "movq"); snprintf(o->operands, sizeof o->operands, "%s, %s", rm, xr); }
    } else if (op2 == 0xB0 || op2 == 0xB1) { /* cmpxchg rm, r */
        int rs = op2 == 0xB0 ? 1 : opsz;
        L = x86_len_modrm(d, len, start, p, rex, addr67, rs, 0, rm, sizeof rm, &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "cmpxchg");
        snprintf(o->operands, sizeof o->operands, "%s, %s", rm, reg_name(regf, rs, rex != 0));
    } else if (op2 == 0xBC || op2 == 0xBD || (op2 == 0xB8 && px == 2)) { /* bsf/bsr/tzcnt/lzcnt/popcnt */
        L = x86_len_modrm(d, len, start, p, rex, addr67, opsz, 0, rm, sizeof rm, &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s",
                 op2 == 0xB8 ? "popcnt" : px == 2 ? (op2 == 0xBC ? "tzcnt" : "lzcnt") : (op2 == 0xBC ? "bsf" : "bsr"));
        snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(regf, opsz, rex != 0), rm);
    } else if (op2 == 0xA4 || op2 == 0xAC) { /* shld/shrd imm8 */
        L = x86_len_modrm(d, len, start, p, rex, addr67, opsz, 1, rm, sizeof rm, &regf, &rip_disp, &has_rip, &imm);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", op2 == 0xA4 ? "shld" : "shrd");
        snprintf(o->operands, sizeof o->operands, "%s, %s, 0x%x", rm, reg_name(regf, opsz, rex != 0), imm & 0xFFu);
    } else if (op2 == 0xA5 || op2 == 0xAD) { /* shld/shrd cl */
        L = x86_len_modrm(d, len, start, p, rex, addr67, opsz, 0, rm, sizeof rm, &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", op2 == 0xA5 ? "shld" : "shrd");
        snprintf(o->operands, sizeof o->operands, "%s, %s, cl", rm, reg_name(regf, opsz, rex != 0));
    } else if (op2 == 0x02 || op2 == 0x03) { /* lar/lsl r, rm16 */
        L = x86_len_modrm(d, len, start, p, rex, addr67, 2, 0, rm, sizeof rm, &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", op2 == 0x02 ? "lar" : "lsl");
        snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(regf, opsz, rex != 0), rm);
    } else if (op2 == 0xB2 || op2 == 0xB4 || op2 == 0xB5) { /* lss/lfs/lgs r, mem */
        L = x86_len_modrm(d, len, start, p, rex, addr67, opsz, 0, rm, sizeof rm, &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        if (((d[p] >> 6) & 3) == 3) { o->len = L; o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, "db"); db_bytes(o, d, L, start); set_text(o); return L; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", op2 == 0xB2 ? "lss" : op2 == 0xB4 ? "lfs" : "lgs");
        snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(regf, opsz, rex != 0), rm);
    } else if (op2 == 0xB9) { /* ud1 r, rm */
        L = x86_len_modrm(d, len, start, p, rex, addr67, opsz, 0, rm, sizeof rm, &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "ud1");
        snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(regf, opsz, rex != 0), rm);
    } else if (op2 == 0xC3) { /* movnti mem, r */
        int rs = (rex & 8) ? 8 : 4;
        L = x86_len_modrm(d, len, start, p, rex, addr67, rs, 0, rm, sizeof rm, &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        if (((d[p] >> 6) & 3) == 3) { o->len = L; o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, "db"); db_bytes(o, d, L, start); set_text(o); return L; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "movnti");
        snprintf(o->operands, sizeof o->operands, "%s, %s", rm, reg_name(regf, rs, rex != 0));
    } else if (op2 >= 0x20 && op2 <= 0x23) { /* mov to/from CR/DR */
        char cb[8];
        L = x86_len_modrm(d, len, start, p, rex, addr67, 8, 0, rm, sizeof rm, &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        if (((d[p] >> 6) & 3) != 3) { o->len = L; o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, "db"); db_bytes(o, d, L, start); set_text(o); return L; }
        snprintf(cb, sizeof cb, "%c%c%u", (op2 == 0x20 || op2 == 0x22) ? 'c' : 'd', (op2 == 0x20 || op2 == 0x22) ? 'r' : 'r', regf & 15);
        snprintf(o->mnemonic, sizeof o->mnemonic, "mov");
        if (op2 == 0x20 || op2 == 0x21) snprintf(o->operands, sizeof o->operands, "%s, %s", rm, cb);
        else snprintf(o->operands, sizeof o->operands, "%s, %s", cb, rm);
    } else if (op2 == 0x00) { /* sldt/str/lldt/ltr/verr/verw */
        static const char *const G0[6] = { "sldt","str","lldt","ltr","verr","verw" };
        int g = (d[p] >> 3) & 7;
        int rs = g <= 1 ? opsz : 2;
        L = x86_len_modrm(d, len, start, p, rex, addr67, rs, 0, rm, sizeof rm, &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        if (g > 5) { o->len = L; o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, "db"); db_bytes(o, d, L, start); set_text(o); return L; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", G0[g]);
        snprintf(o->operands, sizeof o->operands, "%s", rm);
    } else if (op2 == 0x01) { /* sgdt/monitor/... group */
        static const char *const SP1[8][8] = {
            { "enclv","vmcall","vmlaunch","vmresume","vmxoff","pconfig","wrmsrns","pbndkb" },
            { "monitor","mwait","clac","stac",NULL,NULL,NULL,"encls" },
            { "xgetbv","xsetbv",NULL,NULL,"vmfunc","xend","xtest","enclu" },
            { "vmrun","vmmcall","vmload","vmsave","stgi","clgi","skinit","invlpga" },
            { NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL },
            { "serialize",NULL,NULL,NULL,NULL,NULL,"rdpkru","wrpkru" },
            { NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL },
            { "swapgs","rdtscp","monitorx","mwaitx","clzero","rdpru","invlpgb","tlbsync" }
        };
        static const char *const MEM1[8] = { "sgdt","sidt","lgdt","lidt","smsw",NULL,"lmsw","invlpg" };
        int g = (d[p] >> 3) & 7, m3 = ((d[p] >> 6) & 3) == 3, rm3 = d[p] & 7;
        int rs = g == 4 ? (m3 ? opsz : 2) : g == 6 ? 2 : 16;
        L = x86_len_modrm(d, len, start, p, rex, addr67, rs, 0, rm, sizeof rm, &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        if (m3 && g == 4) { snprintf(o->mnemonic, sizeof o->mnemonic, "smsw"); snprintf(o->operands, sizeof o->operands, "%s", rm); }
        else if (m3 && g == 6) { snprintf(o->mnemonic, sizeof o->mnemonic, "lmsw"); snprintf(o->operands, sizeof o->operands, "%s", rm); }
        else if (m3 && SP1[g][rm3]) snprintf(o->mnemonic, sizeof o->mnemonic, "%s", SP1[g][rm3]);
        else if (!m3 && MEM1[g]) { snprintf(o->mnemonic, sizeof o->mnemonic, "%s", MEM1[g]); snprintf(o->operands, sizeof o->operands, "%s", rm); }
        else { o->len = L; o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, "db"); db_bytes(o, d, L, start); set_text(o); return L; }
    } else if (op2 == 0x18) { /* prefetch hints (mem only) */
        static const char *const PF[8] = { "prefetchnta","prefetcht0","prefetcht1","prefetcht2","prefetchrst2",NULL,"prefetchit1","prefetchit0" };
        int g = (d[p] >> 3) & 7;
        L = x86_len_modrm(d, len, start, p, rex, addr67, 1, 0, rm, sizeof rm, &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        if (!PF[g] || ((d[p] >> 6) & 3) == 3) { o->len = L; o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, "db"); db_bytes(o, d, L, start); set_text(o); return L; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", PF[g]);
        snprintf(o->operands, sizeof o->operands, "%s", rm);
    } else if (op2 == 0x0D) { /* prefetch group (mem only) */
        static const char *const PF3[3] = { "prefetch","prefetchw","prefetchwt1" };
        int g = (d[p] >> 3) & 7;
        L = x86_len_modrm(d, len, start, p, rex, addr67, 1, 0, rm, sizeof rm, &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        if (g > 2 || ((d[p] >> 6) & 3) == 3) { o->len = L; o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, "db"); db_bytes(o, d, L, start); set_text(o); return L; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", PF3[g]);
        snprintf(o->operands, sizeof o->operands, "%s", rm);
    } else if (op2 == 0xAE) { /* fxsave/fences/fsgsbase/... group */
        static const char *const AEM[8] = { "fxsave","fxrstor","ldmxcsr","stmxcsr","xsave","xrstor","xsaveopt","clflush" };
        static const char *const AEF[8] = { "rdfsbase","rdgsbase","wrfsbase","wrgsbase","ptwrite",NULL,"umonitor",NULL };
        int g = (d[p] >> 3) & 7, m3 = ((d[p] >> 6) & 3) == 3, arm = d[p] & 7;
        const char *mn = NULL;
        int rs = 16, showrm = 1;
        if (px == 2 && m3) {
            if (g == 5) mn = (rex & 8) ? "incsspq" : "incsspd";
            else if (g == 7) { if (!arm) { mn = "sfence"; showrm = 0; } }
            else mn = AEF[g];
            rs = g == 6 ? 8 : opsz;
        } else if (!m3) {
            if (px == 2 && g == 4) mn = "ptwrite";
            else if (px == 2 && g == 6) mn = "clrssbsy";
            else if (px == 1 && g == 6) mn = "clwb";
            else if (px == 1 && g == 7) mn = "clflushopt";
            else if ((rex & 8) && g != 2 && g != 3 && g != 7) { snprintf(o->mnemonic, sizeof o->mnemonic, "%s64", AEM[g]); mn = o->mnemonic; }
            else mn = AEM[g];
            if (g == 2 || g == 3) rs = 4; else if (g == 7) rs = 1;
        } else {
            if (!arm) { mn = g == 5 ? "lfence" : g == 6 ? "mfence" : g == 7 ? "sfence" : NULL; showrm = 0; }
            rs = opsz;
        }
        L = x86_len_modrm(d, len, start, p, rex, addr67, rs, 0, rm, sizeof rm, &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        if (!mn) { o->len = L; o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, "db"); db_bytes(o, d, L, start); set_text(o); return L; }
        if (mn != o->mnemonic) snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
        if (showrm) snprintf(o->operands, sizeof o->operands, "%s", rm);
    } else if (op2 == 0xC7) { /* cmpxchg8b/rdrand/... group */
        static const char *const C7M[8] = { NULL,NULL,NULL,"xrstors","xsavec","xsaves","vmptrld","vmptrst" };
        int g = (d[p] >> 3) & 7, m3 = ((d[p] >> 6) & 3) == 3;
        const char *mn = NULL; int rs = 8;
        if (m3) { if (g == 6) { mn = f3 ? "senduipi" : "rdrand"; rs = f3 ? 8 : opsz; } else if (g == 7) { mn = f3 ? "rdpid" : "rdseed"; rs = f3 ? 8 : opsz; } }
        else if (g == 1) { mn = (rex & 8) ? "cmpxchg16b" : "cmpxchg8b"; rs = (rex & 8) ? 16 : 8; }
        else mn = C7M[g];
        L = x86_len_modrm(d, len, start, p, rex, addr67, rs, 0, rm, sizeof rm, &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        if (!mn) { o->len = L; o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, "db"); db_bytes(o, d, L, start); set_text(o); return L; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
        snprintf(o->operands, sizeof o->operands, "%s", rm);
    } else if (op2 == 0x1C) { /* cldemote (reg 0, mem only) */
        L = x86_len_modrm(d, len, start, p, rex, addr67, 1, 0, rm, sizeof rm, &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        if (((d[p] >> 6) & 3) == 3 || ((d[p] >> 3) & 7) != 0) { o->len = L; o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, "db"); db_bytes(o, d, L, start); set_text(o); return L; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "cldemote");
        snprintf(o->operands, sizeof o->operands, "%s", rm);
    } else if (op2 == 0x0F) { /* 3DNow! suffix group */
        static const char *const DN3[256] = {
            [0x0C]="pi2fw",[0x0D]="pi2fd",[0x1C]="pf2iw",[0x1D]="pf2id",[0x8A]="pfnacc",[0x8E]="pfpnacc",
            [0x90]="pfcmpge",[0x94]="pfmin",[0x96]="pfrcp",[0x97]="pfrsqrt",[0x9A]="pfsub",[0x9E]="pfadd",
            [0xA0]="pfcmpgt",[0xA4]="pfmax",[0xA6]="pfrcpit1",[0xA7]="pfrsqit1",[0xAA]="pfsubr",[0xAE]="pfacc",
            [0xB0]="pfcmpeq",[0xB4]="pfmul",[0xB6]="pfrcpit2",[0xB7]="pmulhrw",[0xBB]="pswapd",[0xBF]="pavgusb" };
        const char *mn3 = NULL;
        char xr3[16];
        L = x86_len_modrm(d, len, start, p, rex, addr67, 8, 1, rm, sizeof rm, &regf, &rip_disp, &has_rip, &imm);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        mn3 = DN3[imm & 0xFFu];
        if (!mn3) { o->len = L; o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, "db"); db_bytes(o, d, L, start); set_text(o); return L; }
        if (((d[p] >> 6) & 3) == 3) snprintf(rm, sizeof rm, "mm%u", (unsigned)(d[p] & 7));
        snprintf(xr3, sizeof xr3, "mm%u", (unsigned)(regf & 7));
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn3);
        snprintf(o->operands, sizeof o->operands, "%s, %s", xr3, rm);
    } else if (op2 == 0x1E && px == 2) { /* endbr/rdssp (F3) */
        int mb = d[p];
        L = x86_len_modrm(d, len, start, p, rex, addr67, opsz, 0, rm, sizeof rm, &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        if (mb == 0xFA || mb == 0xFB) snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mb == 0xFA ? "endbr64" : "endbr32");
        else if (((mb >> 6) & 3) == 3 && ((mb >> 3) & 7) == 1) {
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", (rex & 8) ? "rdsspq" : "rdsspd");
            snprintf(o->operands, sizeof o->operands, "%s", rm);
        } else { o->len = L; o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, "db"); db_bytes(o, d, L, start); set_text(o); return L; }
    } else if (op2 == 0xA6 || op2 == 0xA7) { /* PadLock montmul/xsha/xcrypt/xstorerng: mod=3, rm=0 only */
        static const char *const PAD6[3] = {"montmul", "xsha1", "xsha256"};
        static const char *const PAD7[6] = {"xstorerng", "xcryptecb", "xcryptcbc", "xcryptctr", "xcryptcfb", "xcryptofb"};
        L = x86_len_modrm(d, len, start, p, rex, addr67, 4, 0, rm, sizeof rm, &regf, &rip_disp, &has_rip, NULL);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        if (((d[p] >> 6) & 3) != 3 || (d[p] & 7) != 0 || (regf & 7) >= (op2 == 0xA6 ? 3u : 6u)) { o->len = L; o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, "db"); db_bytes(o, d, L, start); set_text(o); return L; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", op2 == 0xA6 ? PAD6[regf & 7] : PAD7[regf & 7]);
    } else if (op2 == 0x78 || op2 == 0x79) { /* vmread/vmwrite/extrq/insertq */
        int m3 = ((d[p] >> 6) & 3) == 3;
        int isx = px == 1 && m3, isq = px == 3 && m3;
        int isz2 = op2 == 0x78 && (isx || isq);
        L = x86_len_modrm(d, len, start, p, rex, addr67, isx || isq ? 16 : 8, isz2 ? 1 : 0, rm, sizeof rm, &regf, &rip_disp, &has_rip, &imm);
        if (L < 0) { fallback_db(o, d, len, start); return 1; }
        if (isx || isq) {
            if (m3) snprintf(rm, sizeof rm, "xmm%d", (d[p] & 7) | ((rex & 1) ? 8 : 0));
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", isx ? "extrq" : "insertq");
            if (op2 == 0x78) {
                int i2;
                if (start + (size_t)L >= len) { fallback_db(o, d, len, start); return 1; }
                i2 = d[start + (size_t)L]; L += 1;
                if (isx) snprintf(o->operands, sizeof o->operands, "%s, 0x%x, 0x%x", rm, imm & 0xFFu, i2);
                else snprintf(o->operands, sizeof o->operands, "xmm%d, %s, 0x%x, 0x%x", regf & 15, rm, imm & 0xFFu, i2);
            } else snprintf(o->operands, sizeof o->operands, "xmm%d, %s", regf & 15, rm);
        } else if (op2 == 0x78) {
            snprintf(o->mnemonic, sizeof o->mnemonic, "vmread");
            snprintf(o->operands, sizeof o->operands, "%s, %s", rm, reg_name(regf, 8, rex != 0));
        } else {
            snprintf(o->mnemonic, sizeof o->mnemonic, "vmwrite");
            snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(regf, 8, rex != 0), rm);
        }
    } else if ((op2 >= 0x10 && op2 <= 0x17) || (op2 >= 0x2A && op2 <= 0x2F) ||
               (op2 >= 0x51 && op2 <= 0x5F) || (op2 >= 0x60 && op2 <= 0x6E) ||
               (op2 >= 0x70 && op2 <= 0x76) || op2 == 0x7C || op2 == 0x7D || op2 == 0x7E ||
               op2 == 0xC2 || op2 == 0xC4 || op2 == 0xC5 || op2 == 0xC6 ||
               (op2 >= 0xD0 && op2 <= 0xD5) || (op2 >= 0xD8 && op2 <= 0xDF) ||
               (op2 >= 0xE0 && op2 <= 0xE7) || (op2 >= 0xE8 && op2 <= 0xEF) ||
               op2 == 0x50 || op2 == 0xD7 ||
               (op2 >= 0xF0 && op2 <= 0xF8) || (op2 >= 0xF9 && op2 <= 0xFE)) { /* SSE/SSE2 */
        static const char *const FPS[4] = { "ps","pd","ss","sd" };
        static const char *const INTMN[256] = {
            [0x60]="punpcklbw",[0x61]="punpcklwd",[0x62]="punpckldq",[0x63]="packsswb",
            [0x64]="pcmpgtb",[0x65]="pcmpgtw",[0x66]="pcmpgtd",[0x67]="packuswb",
            [0x68]="punpckhbw",[0x69]="punpckhwd",[0x6A]="punpckhdq",[0x6B]="packssdw",
            [0x74]="pcmpeqb",[0x75]="pcmpeqw",[0x76]="pcmpeqd",
            [0xD1]="psrlw",[0xD2]="psrld",[0xD3]="psrlq",[0xD4]="paddq",[0xD5]="pmullw",
            [0xD8]="psubusb",[0xD9]="psubusw",[0xDA]="pminub",[0xDB]="pand",
            [0xDC]="paddusb",[0xDD]="paddusw",[0xDE]="pmaxub",[0xDF]="pandn",
            [0xE0]="pavgb",[0xE1]="psraw",[0xE2]="psrad",[0xE3]="pavgw",
            [0xE4]="pmulhuw",[0xE5]="pmulhw",[0xE8]="psubsb",[0xE9]="psubsw",
            [0xEA]="pminsw",[0xEB]="por",[0xEC]="paddsb",[0xED]="paddsw",
            [0xEE]="pmaxsw",[0xEF]="pxor",[0xF1]="psllw",[0xF2]="pslld",
            [0xF3]="psllq",[0xF4]="pmuludq",[0xF5]="pmaddwd",[0xF6]="psadbw",
            [0xF8]="psubb",[0xF9]="psubw",[0xFA]="psubd",[0xFB]="psubq",
            [0xFC]="paddb",[0xFD]="paddw",[0xFE]="paddd"
        };
        char xr[16], mnb[16];
        const char *mn = NULL;
        int dir = 0, isz = 0, gprm = 0, rsz = 4, mmvec = 0;
        if (op2 == 0x51 || op2 == 0x54 || op2 == 0x55 || op2 == 0x56 || op2 == 0x57 ||
            op2 == 0x58 || op2 == 0x59 || op2 == 0x5C || op2 == 0x5D || op2 == 0x5E || op2 == 0x5F) {
            const char *stem = op2 == 0x51 ? "sqrt" : op2 == 0x54 ? "and" : op2 == 0x55 ? "andn"
                : op2 == 0x56 ? "or" : op2 == 0x57 ? "xor" : op2 == 0x58 ? "add"
                : op2 == 0x59 ? "mul" : op2 == 0x5C ? "sub" : op2 == 0x5D ? "min"
                : op2 == 0x5E ? "div" : "max";
            snprintf(mnb, sizeof mnb, "%s%s", stem,
                     (op2 >= 0x54 && op2 <= 0x57) ? (px == 1 ? "pd" : "ps") : FPS[px]); mn = mnb;
        } else if (op2 == 0x52 || op2 == 0x53) {
            snprintf(mnb, sizeof mnb, "%s%s", op2 == 0x52 ? "rsqrt" : "rcp", px == 2 ? "ss" : "ps"); mn = mnb;
        } else if (op2 == 0x5A) mn = px == 0 ? "cvtps2pd" : px == 1 ? "cvtpd2ps" : px == 2 ? "cvtss2sd" : "cvtsd2ss";
        else if (op2 == 0x5B) mn = px == 1 ? "cvtps2dq" : px == 2 ? "cvttps2dq" : "cvtdq2ps";
        else if (op2 == 0x10 || op2 == 0x11) { static const char *const T[4] = { "movups","movupd","movss","movsd" }; mn = T[px]; dir = (op2 == 0x11); }
        else if (op2 == 0x12) mn = px == 0 ? "movlps" : px == 1 ? "movlpd" : px == 2 ? "movsldup" : "movddup";
        else if (op2 == 0x13) { mn = px == 1 ? "movlpd" : "movlps"; dir = 1; }
        else if (op2 == 0x14) mn = px == 1 ? "unpcklpd" : "unpcklps";
        else if (op2 == 0x15) mn = px == 1 ? "unpckhpd" : "unpckhps";
        else if (op2 == 0x16) mn = px == 2 ? "movshdup" : px == 1 ? "movhpd" : "movhps";
        else if (op2 == 0x17) { mn = px == 1 ? "movhpd" : "movhps"; dir = 1; }
        else if (op2 == 0x2A) { static const char *const T[4] = { "cvtpi2ps","cvtpi2pd","cvtsi2ss","cvtsi2sd" }; mn = T[px]; if (px >= 2) { gprm = 1; rsz = opsz; } }
        else if (op2 == 0x2B) { static const char *const T[4] = { "movntps","movntpd","movntss","movntsd" }; mn = T[px]; dir = 1; }
        else if (op2 == 0x2C) mn = px == 0 ? "cvttps2pi" : px == 1 ? "cvttpd2pi" : px == 2 ? "cvttss2si" : "cvttsd2si";
        else if (op2 == 0x2D) mn = px == 0 ? "cvtps2pi" : px == 1 ? "cvtpd2pi" : px == 2 ? "cvtss2si" : "cvtsd2si";
        else if (op2 == 0x2E) mn = px == 1 ? "ucomisd" : "ucomiss";
        else if (op2 == 0x2F) mn = px == 1 ? "comisd" : "comiss";
        else if (op2 == 0x6C) mn = px == 1 ? "punpcklqdq" : NULL;
        else if (op2 == 0x6D) mn = px == 1 ? "punpckhqdq" : NULL;
        else if (op2 == 0x6E) { mn = (rex & 8) ? "movq" : "movd"; gprm = 1; rsz = (rex & 8) ? 8 : 4; mmvec = 1; }
        else if (op2 == 0x70) { static const char *const T[4] = { "pshufw","pshufd","pshufhw","pshuflw" }; mn = T[px]; isz = 1; mmvec = (px == 0); }
        else if (op2 == 0x71 || op2 == 0x72 || op2 == 0x73) { isz = 1; mmvec = 1; } /* resolved after modrm */
        else if (op2 == 0x7C) mn = px == 1 ? "haddpd" : px == 3 ? "haddps" : NULL;
        else if (op2 == 0x7D) mn = px == 1 ? "hsubpd" : px == 3 ? "hsubps" : NULL;
        else if (op2 == 0x7E) {
            if (px == 2) { mn = "movq"; if (rex & 8) { gprm = 1; rsz = 8; dir = 1; mmvec = 1; } }
            else { mn = (rex & 8) ? "movq" : "movd"; gprm = 1; rsz = (rex & 8) ? 8 : 4; dir = 1; mmvec = 1; }
        }
        else if (op2 == 0xC2) { static const char *const T[4] = { "cmpps","cmppd","cmpss","cmpsd" }; mn = T[px]; isz = 1; }
        else if (op2 == 0xC4) { mn = "pinsrw"; isz = 1; gprm = 1; rsz = 4; mmvec = 1; }
        else if (op2 == 0xC5) { mn = "pextrw"; isz = 1; dir = 2; mmvec = 1; }
        else if (op2 == 0xC6) { mn = px == 1 ? "shufpd" : "shufps"; isz = 1; }
        else if (op2 == 0xD0) mn = px == 1 ? "addsubpd" : px == 3 ? "addsubps" : NULL;
        else if (op2 == 0xF0) mn = px == 3 ? "lddqu" : NULL;
        else if (op2 == 0xF7) { mn = px == 1 ? "maskmovdqu" : "maskmovq"; mmvec = 1; }
        else if (op2 == 0xE6) mn = px == 1 ? "cvttpd2dq" : px == 2 ? "cvtdq2pd" : px == 3 ? "cvtpd2dq" : NULL;
        else if (op2 == 0x50) mn = ((d[p] >> 6) & 3) == 3 ? (px == 1 ? "movmskpd" : "movmskps") : NULL;
        else if (op2 == 0xD7) { mn = ((d[p] >> 6) & 3) == 3 ? "pmovmskb" : NULL; mmvec = 1; }
        else if (op2 == 0xE7) { mn = px == 1 ? "movntdq" : "movntq"; dir = 1; mmvec = 1; }
        else if (INTMN[op2]) { mn = INTMN[op2]; mmvec = 1; }
        L = x86_len_modrm(d, len, start, p, rex, addr67, gprm ? rsz : 4, isz, rm, sizeof rm,
                          &regf, &rip_disp, &has_rip, &imm);
        if (L < 0 && !mn && !(op2 >= 0x71 && op2 <= 0x73)) has_rip = false; /* truncated rejected form: fall through to opcode-stage db */
        else if (L < 0) { fallback_db(o, d, len, start); return 1; }
        if (!mn && !(op2 >= 0x71 && op2 <= 0x73)) { /* rejection length: 0F+opcode only (no ModRM) */
            int fl = (int)(p - start);
            o->len = fl; o->valid = false;
            snprintf(o->mnemonic, sizeof o->mnemonic, "db");
            db_bytes(o, d, fl, start);
            set_text(o);
            return fl;
        }
        if (op2 == 0x12 && px <= 1 && ((d[p] >> 6) & 3) == 3) mn = "movhlps";
        if (op2 == 0x16 && px != 2 && ((d[p] >> 6) & 3) == 3) mn = "movlhps";
        if ((op2 >= 0x71 && op2 <= 0x73)) {
            const char *stem = (regf & 7) == 2 ? "psrl" : (regf & 7) == 4 ? "psra" : (regf & 7) == 6 ? "psll" : NULL;
            const char *suf = op2 == 0x71 ? "w" : "d";
            const char *m73 = (regf & 7) == 2 ? "psrlq" : (regf & 7) == 3 ? "psrldq"
                            : (regf & 7) == 6 ? "psllq" : (regf & 7) == 7 ? "pslldq" : NULL;
            if (op2 == 0x73 && (!m73 || ((d[p] >> 6) & 3) != 3 ||
                                (((regf & 7) == 3 || (regf & 7) == 7) && px != 1))) {
                o->len = L; o->valid = false;
                snprintf(o->mnemonic, sizeof o->mnemonic, "db");
                db_bytes(o, d, L, start);
                set_text(o);
                return L;
            }
            if (op2 != 0x73 && (!stem || ((d[p] >> 6) & 3) != 3)) {
                o->len = L; o->valid = false;
                snprintf(o->mnemonic, sizeof o->mnemonic, "db");
                db_bytes(o, d, L, start);
                set_text(o);
                return L;
            }
            if (op2 == 0x73) mn = m73;
            else { snprintf(mnb, sizeof mnb, "%s%s", stem, suf); mn = mnb; }
        }
        if (((op2 == 0x13 || op2 == 0x17 || op2 == 0x2B || op2 == 0xF0 || op2 == 0xE7) && ((d[p] >> 6) & 3) == 3) ||
            (op2 == 0xF7 && ((d[p] >> 6) & 3) != 3)) { /* mem-only stores/lddqu; maskmov needs regs */
            o->len = L; o->valid = false;
            snprintf(o->mnemonic, sizeof o->mnemonic, "db");
            db_bytes(o, d, L, start);
            set_text(o);
            return L;
        }
        if (op2 == 0xC5 && ((d[p] >> 6) & 3) != 3) { /* pextrw source must be a register */
            o->len = L; o->valid = false;
            snprintf(o->mnemonic, sizeof o->mnemonic, "db");
            db_bytes(o, d, L, start);
            set_text(o);
            return L;
        }
        if (op2 == 0xC2 && (imm & 0xFFu) <= 7) {
            static const char *const PRED[8] = { "eq","lt","le","unord","neq","nlt","nle","ord" };
            snprintf(mnb, sizeof mnb, "cmp%s%s", PRED[imm & 7], FPS[px]); mn = mnb;
        }
        const char *vpd = (mmvec && px != 1) ? "mm" : "xmm";
        const char *vpr = vpd;
        if ((op2 == 0x2C || op2 == 0x2D) && px <= 1) vpd = "mm";
        if (op2 == 0x2A && px <= 1) vpr = "mm";
        if (!gprm && ((d[p] >> 6) & 3) == 3)
            snprintf(rm, sizeof rm, "%s%d", vpr, (d[p] & 7) | ((vpr[0] == 'm' || (rex & 1) == 0) ? 0 : 8));
        snprintf(xr, sizeof xr, "%s%d", vpd, vpd[0] == 'm' ? (regf & 7) : (regf & 15));
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
        if (op2 == 0x50 || op2 == 0xD7)
            snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(regf, 4, rex != 0), rm);
        else if (op2 >= 0x71 && op2 <= 0x73)
            snprintf(o->operands, sizeof o->operands, "%s, 0x%x", rm, imm & 0xFFu);
        else if ((op2 == 0x2C || op2 == 0x2D) && px >= 2)
            snprintf(o->operands, sizeof o->operands, "%s, %s", reg_name(regf, (rex & 8) ? 8 : 4, rex != 0), rm);
        else if (dir == 2) snprintf(o->operands, sizeof o->operands, "%s, %s, 0x%x", reg_name(regf, 4, rex != 0), rm, imm & 0xFFu);
        else if (dir == 1) snprintf(o->operands, sizeof o->operands, "%s, %s", rm, xr);
        else snprintf(o->operands, sizeof o->operands, "%s, %s", xr, rm);
        if (isz && dir != 2 && !(op2 >= 0x71 && op2 <= 0x73) && !(op2 == 0xC2 && (imm & 0xFFu) <= 7)) {
            size_t cur = strlen(o->operands);
            snprintf(o->operands + cur, sizeof o->operands - cur, ", 0x%x", imm & 0xFFu);
        }
    } else {
        /* Unimplemented 0F opcode: no table entry, so the reference
           decoder stops after the opcode byte (no ModRM consumed).
           Still parse the ModRM to surface a rip-relative ref when one
           is present, but report the escapes+opcode length. */
        int fl = (int)(p - start);
        L = x86_len_modrm(d, len, start, p, rex, addr67, 4, 0, rm, sizeof rm,
                          &regf, &rip_disp, &has_rip, &imm);
        if (L < 0) has_rip = false; /* truncated: still emit opcode-stage db */
        o->len = fl; o->valid = false;
        snprintf(o->mnemonic, sizeof o->mnemonic, "db");
        db_bytes(o, d, fl, start);
        if (has_rip) { /* ref target from the would-be full instruction end */
            char tb[32]; size_t cur;
            fmt_hex(tb, sizeof tb, va + (uint64_t)L + rip_disp);
            o->has_ref = true; o->ref = va + (uint64_t)L + rip_disp;
            cur = strlen(o->operands);
            snprintf(o->operands + cur, sizeof o->operands - cur, " ; %s", tb);
        }
        set_text(o);
        return fl;
    }
    o->len = L;
    if (strcmp(o->mnemonic, "db") != 0) o->valid = true;
    if (has_rip) {
        char tb[32]; size_t cur;
        fmt_hex(tb, sizeof tb, va + (uint64_t)L + rip_disp);
        o->has_ref = true; o->ref = va + (uint64_t)L + rip_disp;
        cur = strlen(o->operands);
        snprintf(o->operands + cur, sizeof o->operands - cur, " ; %s", tb);
    }
    set_text(o);
    return L;
}

/* ---------------- ARM64 subset ---------------- */
static void arm_reg(char *buf, size_t cap, int sf, int n, bool sp_ok) {
    if (n == 31) snprintf(buf, cap, "%s", sp_ok ? (sf ? "sp" : "wsp") : (sf ? "xzr" : "wzr"));
    else snprintf(buf, cap, "%c%d", sf ? 'x' : 'w', n);
}
static int64_t sext(uint32_t v, int bits) {
    uint64_t sign, ext;
    if (bits <= 0) return 0;
    if (bits >= 32) return (int64_t)(int32_t)v;
    sign = 1ull << (bits - 1);
    v &= (uint32_t)((1ull << bits) - 1ull);
    ext = (uint64_t)v;
    return (ext & sign) ? (int64_t)(ext - (1ull << bits)) : (int64_t)ext;
}
static const char *const COND[16] = {
    "eq","ne","hs","lo","mi","pl","vs","vc","hi","ls","ge","lt","gt","le","al","nv" };

/* Prefetch operation names by Rt field; NULL entries are reserved
   (callers print "#0x%x", matching otool). Verified against clang. */
static const char *prfop_name(int rt) {
    static const char *const N[32] = {
        "pldl1keep","pldl1strm","pldl2keep","pldl2strm","pldl3keep","pldl3strm","pldslckeep","pldslcstrm",
        "plil1keep","plil1strm","plil2keep","plil2strm","plil3keep","plil3strm","plislckeep","plislcstrm",
        "pstl1keep","pstl1strm","pstl2keep","pstl2strm","pstl3keep","pstl3strm","pstslckeep","pstslcstrm",
        NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL
    };
    return (rt >= 0 && rt < 32) ? N[rt] : NULL;
}
/* Signed ARM immediate in otool style: "#0x8" / "#-0x8". */
static void fmt_arm_simm(char *buf, size_t cap, int64_t v) {
    /* unsigned negation: correct even for INT64_MIN */
    if (v < 0) snprintf(buf, cap, "#-0x%llx", (unsigned long long)(0ull - (uint64_t)v));
    else snprintf(buf, cap, "#0x%llx", (unsigned long long)v);
}

/* ARM logical-immediate bitmask decode. */
/* true when mask (or its complement) fits one MOVZ/MOVN 16-bit chunk */
static int arm_bitmask_movz_encodable(uint64_t mask) {
    int s;
    for (s = 0; s < 64; s += 16) {
        uint64_t chunk = 0xFFFFull << s;
        if ((mask & ~chunk) == 0 || (((~mask) & ~chunk) == 0)) return 1;
    }
    return 0;
}
static uint64_t arm_bitmask(int sf, int N, int immr, int imms, bool *ok) {
    *ok = false;
    if (N == 1 && sf == 0)
        return 0;
    int top = (N << 6) | ((~imms) & 0x3F);
    int len = 0, t;
    if (top == 0)
        return 0;
    for (t = top; t > 1; t >>= 1) len++; /* floor(log2(top)); portable, no __builtin_clz */
    int esize = 1 << len;
    int datasize = sf ? 64 : 32;
    if (esize > datasize)
        return 0;
    int S = imms & (esize - 1);
    int R = immr & (esize - 1);
    if (S == esize - 1)
        return 0;
    uint64_t welem = (1ull << (S + 1)) - 1ull;
    if (R != 0) {
        if (esize == 64)
            welem = (welem >> R) | (welem << (64 - R));
        else {
            uint64_t m = (1ull << esize) - 1ull;
            welem = ((welem >> R) | (welem << (esize - R))) & m;
        }
    }
    uint64_t out = welem;
    int cur = esize;
    while (cur < datasize) {
        out |= out << cur;
        cur *= 2;
    }
    if (datasize == 32)
        out &= 0xFFFFFFFFull;
    *ok = true;
    return out;
}

/* FP scalar register by type: 0=s, 1=d, 3=h. */
static void arm_freg(char *buf, size_t cap, int ty, int n) {
    char c = ty == 1 ? 'd' : ty == 3 ? 'h' : 's';
    snprintf(buf, cap, "%c%d", c, n & 31);
}

/* SIMD vector/scalar/Q registers. */
static void arm_vreg(char *buf, size_t cap, int n) {
    snprintf(buf, cap, "v%u", (unsigned)n & 31u);
}
static void arm_sreg(char *buf, size_t cap, int size, int n) {
    char c = size == 0 ? 'b' : size == 1 ? 'h' : size == 2 ? 's' : 'd';
    snprintf(buf, cap, "%c%u", c, (unsigned)n & 31u);
}
static void arm_qreg(char *buf, size_t cap, int n) {
    snprintf(buf, cap, "q%u", (unsigned)n & 31u);
}
/* FP/SIMD ld/st scalar register by (size,opc): B/H/S/D for opc<2
 * (opc bit0 = load), Q for size=0,opc>=2. Returns load bit, or -1
 * when the (size,opc) pair is unallocated. */
static int arm_vldst_reg(char *buf, size_t cap, int size, int opc, int n) {
    if (opc >= 2) {
        if (size != 0) return -1;
        arm_qreg(buf, cap, n);
    } else if (size == 0) arm_sreg(buf, cap, 0, n);
    else if (size == 1) arm_sreg(buf, cap, 1, n);
    else if (size == 2) arm_sreg(buf, cap, 2, n);
    else arm_sreg(buf, cap, 3, n);
    return opc & 1;
}
/* SVE register by element-size index (0=b,1=h,2=s,3=d). */
static void arm_zreg(char *buf, size_t cap, int n, int esz) {
    snprintf(buf, cap, "z%u.%c", (unsigned)n & 31u, "bhsd"[esz & 3]);
}
static void arm_preg(char *buf, size_t cap, int n) {
    snprintf(buf, cap, "p%u", (unsigned)n & 7u);
}
/* Integer arrangement by (Q,size): 8b/4h/2s/1d or 16b/8h/4s/2d. */
static void arm_arr(char *buf, size_t cap, int q, int size) {
    static const char *const A[2][4] = {
        { "8b", "4h", "2s", "1d" }, { "16b", "8h", "4s", "2d" }
    };
    snprintf(buf, cap, "%s", A[q & 1][size & 3]);
}
/* FP vector element size by (Q,sz): 0=H, 1=S, 2=D, -1=invalid. */
static int arm_fpsize(int q, int sz) {
    static const signed char T[2][4] = { { 1, 0, 1, -1 }, { 0, 2, 1, 2 } };
    return T[q & 1][sz & 3];
}
/* FP arrangement by (Q,sz); empty string if invalid. */
static void arm_fparr(char *buf, size_t cap, int q, int sz) {
    int e = arm_fpsize(q, sz);
    if (e == 0) snprintf(buf, cap, "%s", q ? "8h" : "4h");
    else if (e == 1) snprintf(buf, cap, "%s", q ? "4s" : "2s");
    else if (e == 2) snprintf(buf, cap, "%s", q ? "2d" : "1d");
    else buf[0] = '\0';
}
/* Count-trailing-zeros of a 5-bit imm5; -1 when imm5==0. SIMD copy size. */
static int arm_ctz5(int v) {
    int i;
    for (i = 0; i < 5; i++) if ((v >> i) & 1) return i;
    return -1;
}

/* VFPExpandImm for FMOV (scalar/vector): imm8 -> double. Exact for %.8f. */
static double arm_vfpexpand(int imm8) {
    int a = (imm8 >> 7) & 1;
    int e = ((imm8 >> 4) & 3) + (((imm8 >> 6) & 1) ? -3 : 1);
    double v = (16.0 + (double)(imm8 & 0xF)) / 16.0;
    if (e >= 0) {
        while (e-- > 0)
            v *= 2.0;
    } else {
        while (e++ < 0)
            v /= 2.0;
    }
    return a ? -v : v;
}

static int decode_arm64(const uint8_t *d, size_t len, size_t off, uint64_t va, Insn *o) {
    uint32_t w;
    int rd, rn;
    char b1[16], b2[16], b3[16], b4[16], ib[32], sb[32];
    memset(o, 0, sizeof *o);
    if (off + 4 > len) {
        o->len = (off < len) ? (int)(len - off) : 0;
        if (o->len < 1) o->len = 1;
        o->valid = false;
        snprintf(o->mnemonic, sizeof o->mnemonic, ".word");
        snprintf(o->operands, sizeof o->operands, "0x%02x", (off < len) ? d[off] : 0);
        set_text(o);
        return o->len;
    }
    w = (uint32_t)d[off] | ((uint32_t)d[off + 1] << 8) | ((uint32_t)d[off + 2] << 16) | ((uint32_t)d[off + 3] << 24);
    o->len = 4; o->valid = true;
    rd = w & 31; rn = (w >> 5) & 31;

    if (w == 0xD503201Fu) { snprintf(o->mnemonic, sizeof o->mnemonic, "nop"); set_text(o); return 4; }
    if ((w >> 16) == 0) { snprintf(o->mnemonic, sizeof o->mnemonic, "udf"); snprintf(o->operands, sizeof o->operands, "#0x%x", w & 0xFFFFu); set_text(o); return 4; }
    if (((w >> 25) & 0x7Fu) == 0x6Bu) { /* unconditional branch (register) + PAC/ret/eret */
        int op4 = (w >> 21) & 15, use = (w >> 10) & 3, rmf = (w >> 16) & 31;
        int rlow = w & 31;
        bool fixed_ok = (rmf == 31) && (((w >> 12) & 15) == 0) &&
                        ((use == 0) ? (rlow == 0) : (rlow == 31));
        arm_reg(b1, sizeof b1, 1, rn, false);
        if ((op4 == 0 || op4 == 1) && fixed_ok && (use == 0 || use == 2 || use == 3)) {
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s",
                     op4 ? (use == 3 ? "blrabz" : use == 2 ? "blraaz" : "blr") : (use == 3 ? "brabz" : use == 2 ? "braaz" : "br"));
            snprintf(o->operands, sizeof o->operands, "%s", b1);
            o->is_branch = true; o->is_call = (op4 == 1);
            set_text(o); return 4;
        }
        if (op4 == 2 && fixed_ok && use != 1) {
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s",
                     use == 0 ? "ret" : (use == 2 ? "retaa" : "retab"));
            if (use == 0 && rn != 30) snprintf(o->operands, sizeof o->operands, "%s", b1);
            o->is_branch = true;
            set_text(o); return 4;
        }
        if (op4 == 4 && fixed_ok && (use == 2 || use == 3)) {
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", use == 2 ? "eretaa" : "eretab");
            o->is_branch = true;
            set_text(o); return 4;
        }
        if (w == 0xD69F03E0u) { snprintf(o->mnemonic, sizeof o->mnemonic, "eret"); o->is_branch = true; set_text(o); return 4; }
        if (w == 0xD6BF03E0u) { snprintf(o->mnemonic, sizeof o->mnemonic, "drps"); o->is_branch = true; set_text(o); return 4; }
        if ((op4 == 8 || op4 == 9) && rmf == 31 && (((w >> 12) & 15) == 0) && (use == 2 || use == 3)) {
            arm_reg(b2, sizeof b2, 1, w & 31, true);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s",
                     op4 == 8 ? (use == 2 ? "braa" : "brab") : (use == 2 ? "blraa" : "blrab"));
            snprintf(o->operands, sizeof o->operands, "%s, %s", b1, b2);
            o->is_branch = true; o->is_call = (op4 == 9);
            set_text(o); return 4;
        }
        /* op4 3,6,7,10-15 (PAC strip etc.) and invalid use-bits: .word */
        o->valid = false;
        snprintf(o->mnemonic, sizeof o->mnemonic, ".word");
        snprintf(o->operands, sizeof o->operands, "0x%08x", w);
        set_text(o);
        return 4;
    }
    if ((w & 0xFFE0001Fu) == 0xD4000001u) { /* svc: #0 decimal, else hex */
        int ex = (w >> 5) & 0xFFFF;
        snprintf(o->mnemonic, sizeof o->mnemonic, "svc");
        if (ex) snprintf(o->operands, sizeof o->operands, "#0x%x", ex);
        else snprintf(o->operands, sizeof o->operands, "#0");
        set_text(o); return 4;
    }
    if ((w & 0xFFE0001Fu) == 0xD4000002u) { /* hvc */
        int ex = (w >> 5) & 0xFFFF;
        snprintf(o->mnemonic, sizeof o->mnemonic, "hvc");
        if (ex) snprintf(o->operands, sizeof o->operands, "#0x%x", ex);
        else snprintf(o->operands, sizeof o->operands, "#0");
        set_text(o); return 4;
    }
    if ((w & 0xFFE0001Fu) == 0xD4000003u) { /* smc */
        int ex = (w >> 5) & 0xFFFF;
        snprintf(o->mnemonic, sizeof o->mnemonic, "smc");
        if (ex) snprintf(o->operands, sizeof o->operands, "#0x%x", ex);
        else snprintf(o->operands, sizeof o->operands, "#0");
        set_text(o); return 4;
    }
    if ((w & 0xFFE0001Fu) == 0xD4200000u) { /* brk */
        int ex = (w >> 5) & 0xFFFF;
        snprintf(o->mnemonic, sizeof o->mnemonic, "brk");
        if (ex) snprintf(o->operands, sizeof o->operands, "#0x%x", ex);
        else snprintf(o->operands, sizeof o->operands, "#0");
        o->is_branch = true;
        set_text(o); return 4;
    }
    if ((w & 0xFFE0001Fu) == 0xD4600000u) { /* tcancel */
        int ex = (w >> 5) & 0xFFFF;
        snprintf(o->mnemonic, sizeof o->mnemonic, "tcancel");
        if (ex) snprintf(o->operands, sizeof o->operands, "#0x%x", ex);
        else snprintf(o->operands, sizeof o->operands, "#0");
        set_text(o); return 4;
    }
    if ((w & 0xFFE0001Fu) == 0xD4A00001u || (w & 0xFFE0001Fu) == 0xD4A00002u || (w & 0xFFE0001Fu) == 0xD4A00003u) { /* dcps1/2/3 */
        int ex = (w >> 5) & 0xFFFF;
        snprintf(o->mnemonic, sizeof o->mnemonic, "dcps%u", w & 3u);
        if (ex) snprintf(o->operands, sizeof o->operands, "#0x%x", ex);
        else snprintf(o->operands, sizeof o->operands, "#0");
        set_text(o); return 4;
    }
    if ((w & 0xFFE00000u) == 0xD4E00000u && (((w >> 16) & 31u) == 0 || ((w >> 16) & 31u) == 2u) && !((w >> 12) & 15u) && !(w & 31u)) { /* tenter: imm7 bits11-5, nb form bits20-16=2 */
        snprintf(o->mnemonic, sizeof o->mnemonic, "tenter");
        snprintf(o->operands, sizeof o->operands, "#0x%x%s", (unsigned)((w >> 5) & 127u), ((w >> 16) & 31u) == 2u ? ", nb" : "");
        set_text(o); return 4;
    }
    if ((w & 0xFFE0001Fu) == 0xD4400000u) { /* hlt */
        int ex = (w >> 5) & 0xFFFF;
        snprintf(o->mnemonic, sizeof o->mnemonic, "hlt");
        if (ex) snprintf(o->operands, sizeof o->operands, "#0x%x", ex);
        else snprintf(o->operands, sizeof o->operands, "#0");
        o->is_branch = true;
        set_text(o); return 4;
    }
    if ((w & 0xFC000000u) == 0x14000000u || (w & 0xFC000000u) == 0x94000000u) { /* b/bl */
        bool link = (w & 0xFC000000u) == 0x94000000u;
        uint64_t tgt = va + (uint64_t)(sext(w & 0x03FFFFFFu, 26) * 4);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", link ? "bl" : "b");
        fmt_hex(ib, sizeof ib, tgt);
        snprintf(o->operands, sizeof o->operands, "%s", ib);
        o->is_branch = true; o->is_call = link; o->has_target = true; o->target = tgt;
        set_text(o); return 4;
    }
    if (((w >> 24) & 0xFFu) == 0xF3u && (((w >> 21) & 7u) == 4u || ((w >> 21) & 7u) == 5u) && ((w >> 4) & 1u) && (w & 15u) == 15u) { /* autiasppc/autibsppc */
        uint64_t tgt = va - (uint64_t)(((w >> 5) & 0xFFFFu) * 4u);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", ((w >> 21) & 1) ? "autibsppc" : "autiasppc");
        fmt_hex(ib, sizeof ib, tgt);
        snprintf(o->operands, sizeof o->operands, "%s", ib);
        o->is_branch = true; o->has_target = true; o->target = tgt;
        set_text(o); return 4;
    }
    if ((w & 0xFF00001Fu) == 0x5500001Fu && ((w >> 21) & 7) <= 1) { /* retaasppc/retabsppc: class55, bit4=1, cond=1111, imm16 at bits20-5 subtracted */
        uint64_t tgt = va - (uint64_t)(((w >> 5) & 0xFFFFu) * 4u);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", ((w >> 21) & 1) ? "retabsppc" : "retaasppc");
        fmt_hex(ib, sizeof ib, tgt);
        snprintf(o->operands, sizeof o->operands, "%s", ib);
        o->is_branch = true; o->has_target = true; o->target = tgt;
        set_text(o); return 4;
    }
    if ((w & 0xFF000000u) == 0x54000000u) { /* b.cond / bc.cond (bit4) */
        uint64_t tgt = va + (uint64_t)(sext((w >> 5) & 0x7FFFFu, 19) * 4);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", ((w >> 4) & 1) ? "bc" : "b", COND[w & 15]);
        fmt_hex(ib, sizeof ib, tgt);
        snprintf(o->operands, sizeof o->operands, "%s", ib);
        o->is_branch = true; o->has_target = true; o->target = tgt;
        set_text(o); return 4;
    }
    if ((w & 0x7F000000u) == 0x34000000u || (w & 0x7F000000u) == 0x35000000u) { /* cbz/cbnz */
        int sf = (w >> 31) & 1;
        bool nz = (w & 0x7F000000u) == 0x35000000u;
        uint64_t tgt = va + (uint64_t)(sext((w >> 5) & 0x7FFFFu, 19) * 4);
        arm_reg(b1, sizeof b1, sf, rd, false);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", nz ? "cbnz" : "cbz");
        fmt_hex(ib, sizeof ib, tgt);
        snprintf(o->operands, sizeof o->operands, "%s, %s", b1, ib);
        o->is_branch = true; o->has_target = true; o->target = tgt;
        set_text(o); return 4;
    }
    if ((w & 0x7F000000u) == 0x74000000u || (w & 0x7F000000u) == 0x75000000u) { /* cmpbr: cb<cond> reg / imm forms */
        int sf = (w >> 31) & 1;
        int immform = (w >> 24) & 1;
        int cond3 = (w >> 21) & 7;
        static const char *const CCR[8] = { "gt", "ge", "hi", "hs", NULL, NULL, "eq", "ne" };
        static const char *const CCI[8] = { "gt", "lt", "hi", "lo", NULL, NULL, "eq", "ne" };
        const char *cc = immform ? CCI[cond3] : CCR[cond3];
        if (!cc || (immform && ((w >> 14) & 1)) || (!immform && ((w >> 14) & 1) && !((w >> 15) & 1)) || (!immform && sf && ((w >> 15) & 1))) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        uint64_t tgt = va + (uint64_t)(sext((w >> 5) & 0x1FFu, 9) * 4);
        arm_reg(b1, sizeof b1, sf, rd, false);
        fmt_hex(ib, sizeof ib, tgt);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s%s", (!immform && ((w >> 15) & 1)) ? (((w >> 14) & 1) ? "cbh" : "cbb") : "cb", cc);
        if (immform) snprintf(o->operands, sizeof o->operands, "%s, #0x%x, %s", b1, (w >> 15) & 63, ib);
        else {
            arm_reg(b2, sizeof b2, sf, (w >> 16) & 31, false);
            snprintf(o->operands, sizeof o->operands, "%s, %s, %s", b1, b2, ib);
        }
        o->is_branch = true; o->has_target = true; o->target = tgt;
        set_text(o); return 4;
    }
    if ((w & 0x7F000000u) == 0x36000000u || (w & 0x7F000000u) == 0x37000000u) { /* tbz/tbnz */
        int sf = (w >> 31) & 1;
        bool nz = (w & 0x7F000000u) == 0x37000000u;
        int bit = (int)(((w >> 31) & 1u) << 5) | (int)((w >> 19) & 31u);
        uint64_t tgt = va + (uint64_t)(sext((w >> 5) & 0x3FFFu, 14) * 4);
        arm_reg(b1, sizeof b1, sf, rd, false);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", nz ? "tbnz" : "tbz");
        fmt_hex(ib, sizeof ib, tgt);
        snprintf(o->operands, sizeof o->operands, "%s, #0x%x, %s", b1, bit, ib);
        o->is_branch = true; o->has_target = true; o->target = tgt;
        set_text(o); return 4;
    }
    if ((w & 0x9F000000u) == 0x90000000u) { /* adrp: imm21 = immhi(23-5) : immlo(30-29) */
        int64_t imm = sext((((w >> 5) & 0x7FFFFu) << 2) | ((w >> 29) & 3u), 21) * 4096;
        uint64_t tgt = (va & ~0xFFFULL) + (uint64_t)imm;
        arm_reg(b1, sizeof b1, 1, rd, false);
        snprintf(o->mnemonic, sizeof o->mnemonic, "adrp");
        fmt_hex(ib, sizeof ib, tgt);
        snprintf(o->operands, sizeof o->operands, "%s, %s", b1, ib);
        o->has_target = true; o->target = tgt;
        o->has_ref = true; o->ref = tgt;
        set_text(o); return 4;
    }
    if ((w & 0x9F000000u) == 0x10000000u) { /* adr: imm21 = immhi(23-5) : immlo(30-29) */
        int64_t imm = sext((((w >> 5) & 0x7FFFFu) << 2) | ((w >> 29) & 3u), 21);
        uint64_t tgt = va + (uint64_t)imm;
        arm_reg(b1, sizeof b1, 1, rd, false);
        snprintf(o->mnemonic, sizeof o->mnemonic, "adr");
        fmt_hex(ib, sizeof ib, tgt);
        snprintf(o->operands, sizeof o->operands, "%s, %s", b1, ib);
        o->has_target = true; o->target = tgt;
        o->has_ref = true; o->ref = tgt;
        set_text(o); return 4;
    }
    if (((w >> 24) & 0x1Fu) == 0x11u && ((w >> 28) & 1u)) { /* add/sub imm: bits28-24 = 10001 */
        int sf = (w >> 31) & 1, issub = (w >> 30) & 1, sflag = (w >> 29) & 1;
        int sh = (w >> 22) & 3;
        uint32_t imm12 = (w >> 10) & 0xFFFu;
        if (sh == 3) { /* max/min immediate: sel=bits19-18 (0/1/2/3=smax/umax/smin/umin), imm8 bits17-10 */
            int sel = (w >> 18) & 15;
            static const char *const MX[4] = {"smax", "umax", "smin", "umin"};
            if (issub || sflag || sel > 3) {
                o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
            }
            arm_reg(b1, sizeof b1, sf, rd, false);
            arm_reg(b2, sizeof b2, sf, rn, false);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", MX[sel]);
            if (sel & 1) snprintf(o->operands, sizeof o->operands, "%s, %s, #0x%x", b1, b2, (unsigned)((w >> 10) & 255u));
            else { char ib[16]; fmt_arm_simm(ib, sizeof ib, sext((w >> 10) & 255u, 8)); snprintf(o->operands, sizeof o->operands, "%s, %s, %s", b1, b2, ib); }
            set_text(o); return 4;
        }
        if (sh == 2) { /* addg/subg: 64-bit, no flags */
            if (sf == 0 || sflag) {
                o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
            }
            arm_reg(b1, sizeof b1, 1, rd, true);
            arm_reg(b2, sizeof b2, 1, rn, true);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", issub ? "subg" : "addg");
            snprintf(o->operands, sizeof o->operands, "%s, %s, #0x%x, #0x%x", b1, b2, ((w >> 16) & 63u) * 16u, (w >> 10) & 15u);
            set_text(o); return 4;
        }
        arm_reg(b1, sizeof b1, sf, rd, !sflag);
        arm_reg(b2, sizeof b2, sf, rn, true);
        if (!issub && !sflag && imm12 == 0 && sh == 0 && (rn == 31 || rd == 31)) {
            snprintf(o->mnemonic, sizeof o->mnemonic, "mov");
            snprintf(o->operands, sizeof o->operands, "%s, %s", b1, b2);
        } else if (sflag && rd == 31) {
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", issub ? "cmp" : "cmn");
            if (sh) snprintf(o->operands, sizeof o->operands, "%s, #0x%x, lsl #12 ; =0x%x", b2, imm12, imm12 << 12);
            else snprintf(o->operands, sizeof o->operands, "%s, #0x%x", b2, imm12);
        } else {
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s%s", issub ? "sub" : "add", sflag ? "s" : "");
            if (sh) snprintf(o->operands, sizeof o->operands, "%s, %s, #0x%x, lsl #12 ; =0x%x", b1, b2, imm12, imm12 << 12);
            else snprintf(o->operands, sizeof o->operands, "%s, %s, #0x%x", b1, b2, imm12);
        }
        set_text(o); return 4;
    }
    if (((w >> 23) & 0x3Fu) == 0x25u) { /* MOVZ/MOVK/MOVN (movz/movn print as mov) */
        int sf = (w >> 31) & 1, opc = (w >> 29) & 3, hw = (w >> 21) & 3;
        uint32_t imm16 = (w >> 5) & 0xFFFFu;
        if (!sf && hw >= 2) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        arm_reg(b1, sizeof b1, sf, rd, false);
        if (opc == 2) { /* movz: mov alias with folded value + decimal comment */
            uint64_t v = ((uint64_t)imm16 << (hw * 16)) & (sf ? ~0ull : 0xFFFFFFFFull);
            int64_t sv = sf ? (int64_t)v : (int64_t)(int32_t)v;
            if (imm16 == 0 && hw) {
                snprintf(o->mnemonic, sizeof o->mnemonic, "movz");
                snprintf(o->operands, sizeof o->operands, "%s, #0x%x, lsl #%d", b1, imm16, hw * 16);
            } else {
                fmt_arm_simm(ib, sizeof ib, sv);
                snprintf(o->mnemonic, sizeof o->mnemonic, "mov");
                snprintf(o->operands, sizeof o->operands, "%s, %s ; =%lld", b1, ib, (long long)sv);
            }
        } else if (opc == 0) { /* movn */
            uint64_t v = ~(((uint64_t)imm16 << (hw * 16)) & (sf ? ~0ull : 0xFFFFFFFFull));
            v &= sf ? ~0ull : 0xFFFFFFFFull;
            if ((imm16 == 0 && hw) || (!sf && imm16 == 0xFFFF)) {
                snprintf(o->mnemonic, sizeof o->mnemonic, "movn");
                if (hw) snprintf(o->operands, sizeof o->operands, "%s, #0x%x, lsl #%d", b1, imm16, hw * 16);
                else snprintf(o->operands, sizeof o->operands, "%s, #0x%x", b1, imm16);
            } else {
                int64_t sv = sf ? (int64_t)v : (int64_t)(int32_t)v;
                fmt_arm_simm(ib, sizeof ib, sv);
                snprintf(o->mnemonic, sizeof o->mnemonic, "mov");
                snprintf(o->operands, sizeof o->operands, "%s, %s ; =%lld", b1, ib, (long long)sv);
            }
        } else if (opc == 3) {
            snprintf(o->mnemonic, sizeof o->mnemonic, "movk");
            if (hw) snprintf(o->operands, sizeof o->operands, "%s, #0x%x, lsl #%d", b1, imm16, hw * 16);
            else snprintf(o->operands, sizeof o->operands, "%s, #0x%x", b1, imm16);
        } else { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        set_text(o); return 4;
    }
    if (((w >> 24) & 0x3Fu) == 0x39u && ((w >> 26) & 1u) == 0) { /* ldr/str unsigned imm: 111001 */
        int size = (w >> 30) & 3, opc = (w >> 22) & 3;
        uint32_t imm12 = (w >> 10) & 0xFFFu;
        uint32_t offv = imm12 << size;
        const char *mn = "";
        const char *prf = NULL;
        int sf = 0;
        arm_reg(b2, sizeof b2, 1, rn, true);
        if (opc == 0) mn = size == 0 ? "strb" : size == 1 ? "strh" : "str";
        else if (opc == 1) mn = size == 0 ? "ldrb" : size == 1 ? "ldrh" : "ldr";
        else if (opc == 2 && size == 3) { mn = "prfm"; prf = prfop_name(rd); }
        else if (opc == 2) { mn = size == 0 ? "ldrsb" : size == 1 ? "ldrsh" : "ldrsw"; sf = 1; }
        else if (size < 2) mn = size == 0 ? "ldrsb" : "ldrsh";
        else { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        sf = (size == 3 && opc != 2) ? 1 : sf;
        if (prf) snprintf(b1, sizeof b1, "%s", prf);
        else if (opc == 2 && size == 3) snprintf(b1, sizeof b1, "#0x%x", rd);
        else arm_reg(b1, sizeof b1, sf, rd, false);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
        if (offv) snprintf(o->operands, sizeof o->operands, "%s, [%s, #0x%x]", b1, b2, offv);
        else snprintf(o->operands, sizeof o->operands, "%s, [%s]", b1, b2);
        set_text(o); return 4;
    }
    if (((w >> 24) & 0x3Fu) == 0x3Du) { /* FP/SIMD ldr/str unsigned imm: 111101 */
        int size = (w >> 30) & 3, opc = (w >> 22) & 3;
        uint32_t imm12 = (w >> 10) & 0xFFFu;
        int scale = (size == 0 && opc >= 2) ? 4 : size;
        int ld = arm_vldst_reg(b1, sizeof b1, size, opc, rd);
        if (ld < 0) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        uint32_t offv = imm12 << scale;
        arm_reg(b2, sizeof b2, 1, rn, true);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", ld ? "ldr" : "str");
        if (offv) snprintf(o->operands, sizeof o->operands, "%s, [%s, #0x%x]", b1, b2, offv);
        else snprintf(o->operands, sizeof o->operands, "%s, [%s]", b1, b2);
        set_text(o); return 4;
    }
    if (((w >> 24) & 0x3Fu) == 0x38u && ((w >> 26) & 1u) == 0 && ((w >> 30) & 3) == 3 && ((w >> 21) & 1u) && ((((w >> 10) & 3) == 1) || (((w >> 10) & 3) == 3))) { /* ldraa/ldrab */
        int64_t imm9 = sext((((w >> 22) & 1u) << 9) | ((w >> 12) & 0x1FFu), 10) * 8;
        arm_reg(b1, sizeof b1, 1, rd, false);
        arm_reg(b2, sizeof b2, 1, rn, true);
        fmt_arm_simm(sb, sizeof sb, imm9);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", ((w >> 23) & 1) ? "ldrab" : "ldraa");
        if (((w >> 10) & 3) == 3) snprintf(o->operands, sizeof o->operands, "%s, [%s, %s]!", b1, b2, sb);
        else if (imm9) snprintf(o->operands, sizeof o->operands, "%s, [%s, %s]", b1, b2, sb);
        else snprintf(o->operands, sizeof o->operands, "%s, [%s]", b1, b2);
        set_text(o); return 4;
    }
    if (((w >> 24) & 0x3Fu) == 0x38u && ((w >> 26) & 1u) == 0) { /* ldst class 111000 */
        int size = (w >> 30) & 3, opc = (w >> 22) & 3;
        int64_t imm9 = sext((w >> 12) & 0x1FFu, 9);
        int idx = (w >> 10) & 3;
        int bit21 = (w >> 21) & 1;
        const char *mn = "";
        const char *prf = NULL;
        int sf = 0, invalid = 0;
        arm_reg(b2, sizeof b2, 1, rn, true);
        fmt_arm_simm(sb, sizeof sb, imm9);
        if (idx == 2 && bit21) {
            /* register offset: [base, Rm [, extend [#amount]]] */
            int rm = (w >> 16) & 31, option = (w >> 13) & 7, sbit = (w >> 12) & 1;
            const char *ext = option == 2 ? "uxtw" : option == 3 ? "lsl" :
                              option == 6 ? "sxtw" : option == 7 ? "sxtx" : NULL;
            if (opc == 0) mn = size == 0 ? "strb" : size == 1 ? "strh" : "str";
            else if (opc == 1) mn = size == 0 ? "ldrb" : size == 1 ? "ldrh" : "ldr";
            else if (opc == 2 && size == 3) { mn = "prfm"; prf = prfop_name(rd); }
            else if (opc == 2) { mn = size == 0 ? "ldrsb" : size == 1 ? "ldrsh" : "ldrsw"; sf = 1; }
            else if (size < 2) mn = size == 0 ? "ldrsb" : "ldrsh";
            else invalid = 1;
            if (!ext) invalid = 1;
            if (invalid) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            if (opc == 2 && size == 3 && rd >= 24) { /* RPRFM: prfop6={opt[2],opt[0],S,Rt[2:0]} */
                static const char *const RN[6] = {"pldkeep", "pstkeep", NULL, NULL, "pldstrm", "pststrm"};
                int imm6 = (((option >> 2) & 1) << 5) | (((option & 1)) << 4) | (sbit << 3) | (rd & 7);
                char xb[16];
                arm_reg(xb, sizeof xb, 1, rm, false);
                snprintf(o->mnemonic, sizeof o->mnemonic, "rprfm");
                if (imm6 < 6 && RN[imm6]) snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", RN[imm6], xb, b2);
                else snprintf(o->operands, sizeof o->operands, "#0x%x, %s, [%s]", (unsigned)imm6, xb, b2);
                set_text(o); return 4;
            }
            sf = (size == 3 && opc != 2) ? 1 : sf;
            if (prf) snprintf(b1, sizeof b1, "%s", prf);
            else if (opc == 2 && size == 3) snprintf(b1, sizeof b1, "#0x%x", rd);
            else arm_reg(b1, sizeof b1, sf, rd, false);
            arm_reg(b4, sizeof b4, (option & 1) ? 1 : 0, rm, false);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
            if (option == 3 && !sbit) snprintf(o->operands, sizeof o->operands, "%s, [%s, %s]", b1, b2, b4);
            else if (sbit) snprintf(o->operands, sizeof o->operands, "%s, [%s, %s, %s #%d]", b1, b2, b4, ext, size);
            else snprintf(o->operands, sizeof o->operands, "%s, [%s, %s, %s]", b1, b2, b4, ext);
            set_text(o); return 4;
        }
        if (idx == 2) {
            /* LDTR/STTR unprivileged (imm9, no writeback) */
            if (opc == 0) mn = size == 0 ? "sttrb" : size == 1 ? "sttrh" : "sttr";
            else if (opc == 1) mn = size == 0 ? "ldtrb" : size == 1 ? "ldtrh" : "ldtr";
            else if (opc == 2 && size < 3) { mn = size == 0 ? "ldtrsb" : size == 1 ? "ldtrsh" : "ldtrsw"; sf = 1; }
            else if (opc == 3 && size < 2) mn = size == 0 ? "ldtrsb" : "ldtrsh";
            else invalid = 1;
            if (invalid) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            if (size == 3) sf = 1;
            arm_reg(b1, sizeof b1, sf, rd, false);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
            if (imm9) snprintf(o->operands, sizeof o->operands, "%s, [%s, %s]", b1, b2, sb);
            else snprintf(o->operands, sizeof o->operands, "%s, [%s]", b1, b2);
            set_text(o); return 4;
        }
        if (idx == 0) {
            /* LDUR/STUR unscaled; bit21=1 (bits11-10=00) is LSE atomics */
            if (bit21) {
                int rs = (w >> 16) & 31, aopc = (w >> 12) & 15;
                int ord_a = (w >> 23) & 1, ord_l = (w >> 22) & 1;
                const char *ord = ord_a ? (ord_l ? "al" : "a") : (ord_l ? "l" : "");
                const char *ssz = size == 0 ? "b" : size == 1 ? "h" : "";
                int asf = (size == 3) ? 1 : 0;
                if (ord_a && !ord_l && rs == 31 && aopc == 12) { /* ldapr */
                    arm_reg(b1, sizeof b1, asf, rd, false);
                    arm_reg(b2, sizeof b2, 1, rn, true);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "ldapr%s", ssz);
                    snprintf(o->operands, sizeof o->operands, "%s, [%s]", b1, b2);
                    set_text(o); return 4;
                }
                {
                    static const char *const AOP[9] = { "add","clr","eor","set","smax","smin","umax","umin","swp" };
                    const char *an = NULL;
                    int is_swp = 0, is_rcw = 0;
                    if (aopc < 9) { an = AOP[aopc]; is_swp = (aopc == 8); }
                    else if (aopc == 9) { an = "rcwclr"; is_rcw = 1; }
                    else if (aopc == 10) { an = "rcwswp"; is_rcw = 1; }
                    else if (aopc == 11) { an = "rcwset"; is_rcw = 1; }
                    if (!an) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                    if (is_rcw && size == 3) { /* LS64: st64b (aopc9, Rs=31), st64bv0 (10), st64bv (11); ord must be 00 */
                        arm_reg(b2, sizeof b2, 1, rn, true);
                        if (ord_a || ord_l || (aopc == 9 && rs != 31)) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                        arm_reg(b1, sizeof b1, 1, rd, false);
                        if (aopc == 9) {
                            snprintf(o->mnemonic, sizeof o->mnemonic, "st64b");
                            snprintf(o->operands, sizeof o->operands, "%s, [%s]", b1, b2);
                        } else {
                            arm_reg(b3, sizeof b3, 1, rs, false);
                            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", aopc == 10 ? "st64bv0" : "st64bv");
                            snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", b3, b1, b2);
                        }
                        set_text(o); return 4;
                    }
                    if (is_rcw && size == 2) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                    if (is_rcw) asf = 1;
                    arm_reg(b3, sizeof b3, asf, rs, false);
                    arm_reg(b2, sizeof b2, 1, rn, true);
                    if (!is_swp && !is_rcw && rd == 31 && !ord_a) { /* store alias */
                        snprintf(o->mnemonic, sizeof o->mnemonic, "st%s%s%s", an, ord, ssz);
                        snprintf(o->operands, sizeof o->operands, "%s, [%s]", b3, b2);
                    } else {
                        arm_reg(b1, sizeof b1, asf, rd, false);
                        if (is_swp) snprintf(o->mnemonic, sizeof o->mnemonic, "%s%s%s", an, ord, ssz);
                        else if (is_rcw) snprintf(o->mnemonic, sizeof o->mnemonic, "rcw%s%s%s", size == 1 ? "s" : "", an + 3, ord);
                        else snprintf(o->mnemonic, sizeof o->mnemonic, "ld%s%s%s", an, ord, ssz);
                        snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", b3, b1, b2);
                    }
                    set_text(o); return 4;
                }
            }
            if (opc == 0) mn = size == 0 ? "sturb" : size == 1 ? "sturh" : "stur";
            else if (opc == 1) mn = size == 0 ? "ldurb" : size == 1 ? "ldurh" : "ldur";
            else if (opc == 2 && size == 3) { mn = "prfum"; prf = prfop_name(rd); }
            else if (opc == 2) { mn = size == 0 ? "ldursb" : size == 1 ? "ldursh" : "ldursw"; sf = 1; }
            else if (size < 2) mn = size == 0 ? "ldursb" : "ldursh";
            else invalid = 1;
        } else {
            /* pre/post-indexed LDR/STR; bit21=1 is PAC/LSE territory */
            if (bit21) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            if (opc == 0) mn = size == 0 ? "strb" : size == 1 ? "strh" : "str";
            else if (opc == 1) mn = size == 0 ? "ldrb" : size == 1 ? "ldrh" : "ldr";
            else if (opc == 2 && size < 3) { mn = size == 0 ? "ldrsb" : size == 1 ? "ldrsh" : "ldrsw"; sf = 1; }
            else if (opc == 3 && size < 2) mn = size == 0 ? "ldrsb" : "ldrsh";
            else invalid = 1;
        }
        if (invalid) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        sf = (size == 3 && !(opc == 2 && idx == 0)) ? 1 : sf;
        if (prf) snprintf(b1, sizeof b1, "%s", prf);
        else if (opc == 2 && size == 3 && idx == 0) snprintf(b1, sizeof b1, "#0x%x", rd);
        else arm_reg(b1, sizeof b1, sf, rd, false);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
        if (idx == 3) snprintf(o->operands, sizeof o->operands, "%s, [%s, %s]!", b1, b2, sb);
        else if (idx == 1) snprintf(o->operands, sizeof o->operands, "%s, [%s], %s", b1, b2, sb);
        else if (imm9) snprintf(o->operands, sizeof o->operands, "%s, [%s, %s]", b1, b2, sb);
        else snprintf(o->operands, sizeof o->operands, "%s, [%s]", b1, b2);
        set_text(o); return 4;
    }
    if (((w >> 24) & 0x3Fu) == 0x3Cu) { /* FP/SIMD ldst class 111100 */
        int size = (w >> 30) & 3, opc = (w >> 22) & 3;
        int64_t imm9 = sext((w >> 12) & 0x1FFu, 9);
        int idx = (w >> 10) & 3;
        int bit21 = (w >> 21) & 1;
        int scale = (size == 0 && opc >= 2) ? 4 : size;
        int ld = arm_vldst_reg(b1, sizeof b1, size, opc, rd);
        arm_reg(b2, sizeof b2, 1, rn, true);
        fmt_arm_simm(sb, sizeof sb, imm9);
        if (bit21 && idx == 0 && !((w >> 15) & 1)) { /* FP atomics: LDBFADD/LDFADD family */
            static const char *const FPA[8] = { "add", NULL, NULL, NULL, "max", "min", "maxnm", "minnm" };
            static const char *const ORD[4] = { "", "l", "a", "al" };
            const char *stem = FPA[(w >> 12) & 7];
            int rs = (w >> 16) & 31;
            char g1[8], g2[8];
            if (!stem) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            arm_sreg(g1, sizeof g1, size ? size : 1, rs);
            arm_sreg(g2, sizeof g2, size ? size : 1, rd);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s%s%s", size == 0 ? "ldbf" : "ldf", stem, ORD[opc]);
            snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", g1, g2, b2);
            set_text(o); return 4;
        }
        if (ld < 0 || (idx == 2 && !bit21) || (idx != 2 && bit21)) {
            /* unallocated (size,opc); FP has no unprivileged form;
             * bit21=1 outside register-offset is LSE, GP-only */
            o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
        }
        if (idx == 2) { /* register offset */
            int rm = (w >> 16) & 31, option = (w >> 13) & 7, sbit = (w >> 12) & 1;
            const char *ext = option == 2 ? "uxtw" : option == 3 ? "lsl" :
                              option == 6 ? "sxtw" : option == 7 ? "sxtx" : NULL;
            if (!ext) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            arm_reg(b4, sizeof b4, (option & 1) ? 1 : 0, rm, false);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", ld ? "ldr" : "str");
            if (option == 3 && !sbit) snprintf(o->operands, sizeof o->operands, "%s, [%s, %s]", b1, b2, b4);
            else if (sbit) snprintf(o->operands, sizeof o->operands, "%s, [%s, %s, %s #%d]", b1, b2, b4, ext, scale);
            else snprintf(o->operands, sizeof o->operands, "%s, [%s, %s, %s]", b1, b2, b4, ext);
            set_text(o); return 4;
        }
        if (idx == 0) snprintf(o->mnemonic, sizeof o->mnemonic, "%s", ld ? "ldur" : "stur");
        else snprintf(o->mnemonic, sizeof o->mnemonic, "%s", ld ? "ldr" : "str");
        if (idx == 3) snprintf(o->operands, sizeof o->operands, "%s, [%s, %s]!", b1, b2, sb);
        else if (idx == 1) snprintf(o->operands, sizeof o->operands, "%s, [%s], %s", b1, b2, sb);
        else if (imm9) snprintf(o->operands, sizeof o->operands, "%s, [%s, %s]", b1, b2, sb);
        else snprintf(o->operands, sizeof o->operands, "%s, [%s]", b1, b2);
        set_text(o); return 4;
    }
    if ((((w >> 24) & 0x1Fu) == 0x0Bu || ((w >> 24) & 0x1Fu) == 0x0Au) && ((w >> 26) & 1u) == 0) { /* add/sub/logical shifted reg */
        int cls = (w >> 24) & 0x1F;
        int sf = (w >> 31) & 1, sflag = (w >> 29) & 1;
        int shift = (w >> 22) & 3, rm = (w >> 16) & 31, imm6 = (w >> 10) & 63;
        static const char *const SHN[4] = { "lsl", "lsr", "asr", "ror" };
        arm_reg(b1, sizeof b1, sf, rd, cls == 0x0Bu && !sflag);
        arm_reg(b2, sizeof b2, sf, rn, false);
        arm_reg(b3, sizeof b3, sf, rm, false);
        if (cls == 0x0Au) { /* logical shifted: (opc,N) full table */
            int opc = (w >> 29) & 3, N = (w >> 21) & 1;
            if (!sf && imm6 >= 32) {
                o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
            }
            static const char *const LM[8] = { "and", "bic", "orr", "orn", "eor", "eon", "ands", "bics" };
            const char *mn = LM[opc * 2 + N];
            if (opc == 1 && N == 0 && rn == 31 && shift == 0 && imm6 == 0) {
                snprintf(o->mnemonic, sizeof o->mnemonic, "mov");
                snprintf(o->operands, sizeof o->operands, "%s, %s", b1, b3);
            } else if (opc == 1 && N == 1 && rn == 31) {
                snprintf(o->mnemonic, sizeof o->mnemonic, "mvn");
                if (shift || imm6) snprintf(o->operands, sizeof o->operands, "%s, %s, %s #%d", b1, b3, SHN[shift & 3], imm6);
                else snprintf(o->operands, sizeof o->operands, "%s, %s", b1, b3);
            } else if (opc == 3 && N == 0 && rd == 31) {
                snprintf(o->mnemonic, sizeof o->mnemonic, "tst");
                if (shift || imm6)
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s #%d", b2, b3, SHN[shift & 3], imm6);
                else
                    snprintf(o->operands, sizeof o->operands, "%s, %s", b2, b3);
            } else {
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
                if (shift || imm6)
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s, %s #%d", b1, b2, b3, SHN[shift & 3], imm6);
                else
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s", b1, b2, b3);
            }
            set_text(o); return 4;
        }
        {
            int issub = (w >> 30) & 1;
            if ((w >> 21) & 1) { /* add/sub extended register */
                if (((w >> 22) & 3u) != 0) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                int option = (w >> 13) & 7, amount = (w >> 10) & 7;
                static const char *const EXT[8] = { "uxtb", "uxth", "uxtw", NULL, "sxtb", "sxth", "sxtw", "sxtx" };
                char es[16];
                if (amount > 4) {
                    o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                }
                arm_reg(b2, sizeof b2, sf, rn, true);
                arm_reg(b3, sizeof b3, (sf && (option == 3 || option == 7)) ? 1 : 0, rm, false);
                if (option == 3) {
                    if (amount) snprintf(es, sizeof es, ", lsl #%d", amount);
                    else es[0] = '\0';
                } else if (amount) snprintf(es, sizeof es, ", %s #%d", EXT[option], amount);
                else snprintf(es, sizeof es, ", %s", EXT[option]);
                if (sflag && rd == 31) {
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", issub ? "cmp" : "cmn");
                    snprintf(o->operands, sizeof o->operands, "%s, %s%s", b2, b3, es);
                } else {
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s%s", issub ? "sub" : "add", sflag ? "s" : "");
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s%s", b1, b2, b3, es);
                }
                set_text(o); return 4;
            }
            if (!sf && imm6 >= 32) {
                o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
            }
            if (shift == 3) {
                o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
            }
            arm_reg(b1, sizeof b1, sf, rd, false);
            if (sflag && rd == 31) {
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", issub ? "cmp" : "cmn");
                if (shift || imm6)
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s #%d", b2, b3, SHN[shift & 3], imm6);
                else
                    snprintf(o->operands, sizeof o->operands, "%s, %s", b2, b3);
            } else if (issub && rn == 31) {
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", sflag ? "negs" : "neg");
                if (shift || imm6)
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s #%d", b1, b3, SHN[shift & 3], imm6);
                else
                    snprintf(o->operands, sizeof o->operands, "%s, %s", b1, b3);
            } else {
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s%s", issub ? "sub" : "add", sflag ? "s" : "");
                if (shift || imm6)
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s, %s #%d", b1, b2, b3, SHN[shift & 3], imm6);
                else
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s", b1, b2, b3);
            }
            set_text(o); return 4;
        }
    }
    if (((w >> 24) & 0x3Fu) == 0x18u) { /* ldr/ldrsw-literal, prfm-literal */
        int opc = (w >> 30) & 3;
        int64_t off = sext((w >> 5) & 0x7FFFFu, 19) * 4;
        uint64_t tgt = va + (uint64_t)off;
        const char *prf = (opc == 3) ? prfop_name(rd) : NULL;
        if (opc == 1) fmt_arm_simm(ib, sizeof ib, off);
        else fmt_hex(ib, sizeof ib, tgt);
        if (opc == 3) {
            snprintf(o->mnemonic, sizeof o->mnemonic, "prfm");
            if (prf) snprintf(b1, sizeof b1, "%s", prf);
            else snprintf(b1, sizeof b1, "#0x%x", rd);
        } else {
            arm_reg(b1, sizeof b1, (opc == 1 || opc == 2) ? 1 : 0, rd, false);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", opc == 2 ? "ldrsw" : "ldr");
        }
        snprintf(o->operands, sizeof o->operands, "%s, %s", b1, ib);
        o->has_target = true; o->target = tgt;
        o->has_ref = true; o->ref = tgt;
        set_text(o); return 4;
    }
    if (((w >> 24) & 0x3Fu) == 0x1Cu) { /* FP/SIMD ldr literal: opc 0=S, 1=D, 2=Q */
        int opc = (w >> 30) & 3;
        int64_t off = sext((w >> 5) & 0x7FFFFu, 19) * 4;
        uint64_t tgt = va + (uint64_t)off;
        if (opc == 3) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        if (opc == 0) arm_sreg(b1, sizeof b1, 2, rd);
        else if (opc == 1) arm_sreg(b1, sizeof b1, 3, rd);
        else arm_qreg(b1, sizeof b1, rd);
        fmt_hex(ib, sizeof ib, tgt);
        snprintf(o->mnemonic, sizeof o->mnemonic, "ldr");
        snprintf(o->operands, sizeof o->operands, "%s, %s", b1, ib);
        o->has_target = true; o->target = tgt;
        o->has_ref = true; o->ref = tgt;
        set_text(o); return 4;
    }
    if (((w >> 24) & 0x3Fu) == 0x1Du && !((w >> 21) & 1u)) { /* FP stlur/ldapur + GCS-short family */
        int size = (w >> 30) & 3, opc23 = (w >> 22) & 3;
        int b1110 = (w >> 10) & 3;
        int64_t imm9 = sext((w >> 12) & 0x1FFu, 9);
        if (b1110 == 2) { /* stlur/ldapur FP: bit22 selects, bit23 ignored; oracle prints no imm9 offset here */
            (void)imm9;
            int ld = arm_vldst_reg(b1, sizeof b1, size, opc23, rd);
            if (ld < 0) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            arm_reg(b2, sizeof b2, 1, rn, true);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", ld ? "ldapur" : "stlur");
            snprintf(o->operands, sizeof o->operands, "%s, [%s]", b1, b2);
            set_text(o); return 4;
        }
        if (b1110 == 1) { /* GCS-short: cpyp/cpym/cpye + setg* */
            int f4 = (w >> 12) & 15, rm = (w >> 16) & 31;
            char rb1[8], rb2[8], rb3[8];
            if (size != 0 || rd == 31 || rd == rn || rd == rm || rn == rm) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            arm_reg(rb1, sizeof rb1, 1, rd, false);
            arm_reg(rb2, sizeof rb2, 1, rn, false);
            arm_reg(rb3, sizeof rb3, 1, rm, false);
            if (opc23 == 3) {
                static const char *const SETS[4] = { "setgp", "setgm", "setge", NULL };
                const char *stem = SETS[(w >> 14) & 3];
                if (!stem) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s%s%s", stem, (f4 & 1) ? "t" : "", (f4 & 2) ? "n" : "");
                snprintf(o->operands, sizeof o->operands, "[%s]!, %s!, %s", rb1, rb2, rb3);
            } else {
                static const char *const CPYS[3] = { "cpyp", "cpym", "cpye" };
                const char *mid = (f4 & 3) == 3 ? "t" : (f4 & 1) ? "wt" : (f4 & 2) ? "rt" : "";
                const char *tail = (f4 & 12) == 12 ? "n" : (f4 & 4) ? "wn" : (f4 & 8) ? "rn" : "";
                if (rm == 31) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s%s%s", CPYS[opc23], mid, tail);
                snprintf(o->operands, sizeof o->operands, "[%s]!, [%s]!, %s!", rb1, rb3, rb2);
            }
            set_text(o); return 4;
        }
        o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
    }
    if (((w >> 24) & 0x3Fu) == 0x19u && !((w >> 21) & 1u)) { /* stlur / ldapur / GCS family */
        int size = (w >> 30) & 3, opc23 = (w >> 22) & 3;
        int b1110 = (w >> 10) & 3;
        int64_t imm9 = sext((w >> 12) & 0x1FFu, 9);
        const char *mn = NULL;
        int sf = (size == 3) ? 1 : 0;
        if (b1110 == 1) { /* GCS copy / setp family: size 0 only, Rm=bits20-16, f=bits15-12 */
            int f4 = (w >> 12) & 15, rm = (w >> 16) & 31;
            char rb1[8], rb2[8], rb3[8];
            if (size != 0 || rd == 31 || rd == rn || rd == rm || rn == rm) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            arm_reg(rb1, sizeof rb1, 1, rd, false);
            arm_reg(rb2, sizeof rb2, 1, rn, false);
            arm_reg(rb3, sizeof rb3, 1, rm, false);
            if (opc23 == 3) { /* setp/setm/sete + t/n suffixes */
                static const char *const SETS[4] = { "setp", "setm", "sete", NULL };
                const char *stem = SETS[(w >> 14) & 3];
                if (!stem) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s%s%s", stem, (f4 & 1) ? "t" : "", (f4 & 2) ? "n" : "");
                snprintf(o->operands, sizeof o->operands, "[%s]!, %s!, %s", rb1, rb2, rb3);
            } else { /* cpyfp/cpyfm/cpyfe */
                static const char *const CPYS[3] = { "cpyfp", "cpyfm", "cpyfe" };
                const char *mid = (f4 & 3) == 3 ? "t" : (f4 & 1) ? "wt" : (f4 & 2) ? "rt" : "";
                const char *tail = (f4 & 12) == 12 ? "n" : (f4 & 4) ? "wn" : (f4 & 8) ? "rn" : "";
                if (rm == 31) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s%s%s", CPYS[opc23], mid, tail);
                snprintf(o->operands, sizeof o->operands, "[%s]!, [%s]!, %s!", rb1, rb3, rb2);
            }
            set_text(o); return 4;
        }
        if (b1110 == 2) { /* stilp/ldiapp + stlr/ldapr pair forms */
            int f4 = (w >> 12) & 15, rm = (w >> 16) & 31;
            long long offv = opc23 < 2 ? (size == 3 ? 16 : 8) : (size == 3 ? 8 : 4);
            if (size < 2 || f4 > 1 || (opc23 >= 2 && (rm != 0 || f4 != 0))) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            arm_reg(b1, sizeof b1, sf, rd, false);
            arm_reg(b2, sizeof b2, 1, rn, true);
            if (opc23 < 2) {
                char rb3[8];
                arm_reg(rb3, sizeof rb3, sf, rm, false);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", opc23 == 0 ? "stilp" : "ldiapp");
                if (f4) snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", b1, rb3, b2);
                else if (opc23 == 0) snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, #-%lld]!", b1, rb3, b2, offv);
                else snprintf(o->operands, sizeof o->operands, "%s, %s, [%s], #%lld", b1, rb3, b2, offv);
            } else {
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", opc23 == 2 ? "stlr" : "ldapr");
                if (opc23 == 2) snprintf(o->operands, sizeof o->operands, "%s, [%s, #-%lld]!", b1, b2, offv);
                else snprintf(o->operands, sizeof o->operands, "%s, [%s], #%lld", b1, b2, offv);
            }
            set_text(o); return 4;
        }
        if (b1110 == 3) { /* gcsstr/gcssttr single point */
            if (!(size == 3 && opc23 == 0 && ((w >> 13) & 0xFFu) == 0xF8u)) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            arm_reg(b1, sizeof b1, 1, rd, false);
            arm_reg(b2, sizeof b2, 1, rn, true);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", ((w >> 12) & 1u) ? "gcssttr" : "gcsstr");
            snprintf(o->operands, sizeof o->operands, "%s, [%s]", b1, b2);
            set_text(o); return 4;
        }
        if (opc23 == 0) mn = size == 0 ? "stlurb" : size == 1 ? "stlurh" : "stlur";
        else if (opc23 == 1) mn = size == 0 ? "ldapurb" : size == 1 ? "ldapurh" : "ldapur";
        else if (size != 3 && !(opc23 == 3 && size == 2)) { mn = size == 0 ? "ldapursb" : size == 1 ? "ldapursh" : "ldapursw"; sf = (opc23 == 2) ? 1 : 0; }
        if (!mn) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        arm_reg(b1, sizeof b1, sf, rd, false);
        arm_reg(b2, sizeof b2, 1, rn, true);
        fmt_arm_simm(sb, sizeof sb, imm9);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
        if (imm9) snprintf(o->operands, sizeof o->operands, "%s, [%s, %s]", b1, b2, sb);
        else snprintf(o->operands, sizeof o->operands, "%s, [%s]", b1, b2);
        set_text(o); return 4;
    }
    if (((w >> 24) & 0x3Fu) == 0x19u && ((w >> 21) & 1u)) { /* STG/LDG tag ops, RCW atomics */
        int size = (w >> 30) & 3, op = (w >> 22) & 3, b10 = (w >> 10) & 3;
        int64_t imm9 = sext((w >> 12) & 0x1FFu, 9);
        int rs = (w >> 16) & 31;
        if (size == 3) { /* tag ops: imm9 x16, x-reg Rt */
            static const char *const TGO[4] = { "stg", "stzg", "st2g", "stz2g" };
            static const char *const TGM[4] = { "stzgm", "ldg", "stgm", "ldgm" };
            const char *mn;
            int64_t offv = imm9 * 16;
            if (b10 == 0) {
                mn = TGM[op];
                if (op != 1 && imm9 != 0) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            } else mn = TGO[op];
            arm_reg(b1, sizeof b1, 1, rd, b10 != 0); /* STG-family Rt=31 is sp; LDG/GM forms xzr */
            arm_reg(b2, sizeof b2, 1, rn, true);
            fmt_arm_simm(sb, sizeof sb, offv);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
            if (b10 == 3) snprintf(o->operands, sizeof o->operands, "%s, [%s, %s]!", b1, b2, sb);
            else if (b10 == 1) snprintf(o->operands, sizeof o->operands, "%s, [%s], %s", b1, b2, sb);
            else if (offv) snprintf(o->operands, sizeof o->operands, "%s, [%s, %s]", b1, b2, sb);
            else snprintf(o->operands, sizeof o->operands, "%s, [%s]", b1, b2);
            set_text(o); return 4;
        }
        if (size == 2) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        { /* RCW atomics: op = ordering bits (23=A, 22=L); bit15 o3, bits14-12 opc, bits11-10 op2 */
            static const char *const ORD[4] = { "", "l", "a", "al" };
            const char *ord = ORD[op];
            int o3 = (w >> 15) & 1, opc = (w >> 12) & 7;
            char g1[8], g2[8], g3[8], g4[8];
            arm_reg(b2, sizeof b2, 1, rn, true);
            if (b10 == 1) { /* ldtadd/ldtclr/ldtset (o3=0), swpt (o3=1, opc=0) */
                const char *stem = NULL;
                if (!o3) stem = opc == 0 ? "ldtadd" : opc == 1 ? "ldtclr" : opc == 3 ? "ldtset" : NULL;
                else if (opc == 0) stem = "swpt";
                if (!stem) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                int asf = (size == 1) ? 1 : 0;
                arm_reg(g1, sizeof g1, asf, rs, false);
                arm_reg(g2, sizeof g2, asf, rd, false);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s%s", stem, ord);
                snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", g1, g2, b2);
            } else if (b10 == 2) { /* rcwcas / rcwscas */
                if (o3 || opc) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                arm_reg(g1, sizeof g1, 1, rs, false);
                arm_reg(g2, sizeof g2, 1, rd, false);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s%s", size == 0 ? "rcwcas" : "rcwscas", ord);
                snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", g1, g2, b2);
            } else if (b10 == 3) { /* rcwcasp / rcwscasp */
                if (o3 || opc || (rs & 1) || (rd & 1)) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                arm_reg(g1, sizeof g1, 1, rs, false);
                arm_reg(g2, sizeof g2, 1, rs + 1, false);
                arm_reg(g3, sizeof g3, 1, rd, false);
                arm_reg(g4, sizeof g4, 1, rd + 1, false);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s%s", size == 0 ? "rcwcasp" : "rcwscasp", ord);
                snprintf(o->operands, sizeof o->operands, "%s, %s, %s, %s, [%s]", g1, g2, g3, g4, b2);
            } else { /* op2=0 pair-operand forms: Rt, Rs, [Rn] */
                if (rs == 31) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                const char *stem = NULL;
                if (size == 0 && !o3) stem = opc == 1 ? "ldclrp" : opc == 3 ? "ldsetp" : NULL;
                else if (size == 0) stem = opc == 0 ? "swpp" : opc == 1 ? "rcwclrp" : opc == 2 ? "rcwswpp" : opc == 3 ? "rcwsetp" : NULL;
                else if (o3) stem = opc == 1 ? "rcwsclrp" : opc == 2 ? "rcwsswpp" : opc == 3 ? "rcwssetp" : NULL;
                if (!stem) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                arm_reg(g1, sizeof g1, 1, rd, false);
                arm_reg(g2, sizeof g2, 1, rs, false);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s%s", stem, ord);
                snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", g1, g2, b2);
            }
            set_text(o); return 4;
        }
    }
    if ((((w >> 24) & 0x9Fu) == 0x0Fu || ((w >> 24) & 0x5Fu) == 0x5Fu) && ((w >> 31) & 1u) == 0u && ((w >> 10) & 1u) == 0u) { /* NEON multiply by element / BF16 lane */
        int Q = (int)((w >> 30) & 1u), U = (int)((w >> 29) & 1u), scalar = ((w >> 28) & 1u) != 0;
        int sz = (int)((w >> 22) & 3u), op4 = (int)((w >> 12) & 15u);
        int Rm = (int)((w >> 16) & 31u), Rn = (int)((w >> 5) & 31u), Rd = (int)(w & 31u);
        int iH = (int)((w >> 11) & 1u), iM = (int)((w >> 21) & 1u), iL = (int)((w >> 20) & 1u);
        int kind = 0; /* 1 same, 2 long, 3 fp, 4 bfdot, 5 bfmlal */
        const char *stem = NULL;
        char db[24], nb[32], xb[16], mnb[32];
        int bad = 0, idx = 0;
        if (scalar) {
            if (!U) {
                if (op4 == 3) { kind = 2; stem = "sqdmlal"; }
                else if (op4 == 7) { kind = 2; stem = "sqdmlsl"; }
                else if (op4 == 11) { kind = 2; stem = "sqdmull"; }
                else if (op4 == 12) { kind = 1; stem = "sqdmulh"; }
                else if (op4 == 13) { kind = 1; stem = "sqrdmulh"; }
                else if (op4 == 1 && sz != 1) { kind = 3; stem = "fmla"; }
                else if (op4 == 5 && sz != 1) { kind = 3; stem = "fmls"; }
                else if (op4 == 9 && sz != 1) { kind = 3; stem = "fmul"; }
                else bad = 1;
                if ((kind == 2 && sz > 2) || (sz == 0 && kind != 3) || (kind == 1 && sz == 3)) bad = 1;
            } else {
                if (op4 == 9 && sz != 1) { kind = 3; stem = "fmulx"; }
                else if ((sz == 1 || sz == 2) && op4 == 13) { kind = 7; stem = "sqrdmlah"; }
                else if ((sz == 1 || sz == 2) && op4 == 15) { kind = 7; stem = "sqrdmlsh"; }
                else bad = 1;
            }
        } else if (sz == 0) { /* FP16 lane */
            if (!U && op4 == 1) { kind = 3; stem = "fmla"; }
            else if (!U && op4 == 5) { kind = 3; stem = "fmls"; }
            else if (!U && op4 == 9) { kind = 3; stem = "fmul"; }
            else if (U && op4 == 9) { kind = 3; stem = "fmulx"; }
            else if (!U && op4 == 0) { kind = 6; stem = "fdot"; }
            else if (!U && op4 == 15) { kind = 6; stem = "sudot"; }
            else if (U && op4 == 8) { kind = 6; stem = Q ? "fmlalltb" : "fmlallbb"; }
            else bad = 1;
        }
        else if (sz == 3) {
            if (!U && op4 == 0) { kind = 6; stem = Q ? "fmlalt" : "fmlalb"; }
            else if (!U && op4 == 15) { kind = 5; stem = Q ? "bfmlalt" : "bfmlalb"; }
            else if (!U && Q && op4 == 1) { kind = 3; stem = "fmla"; }
            else if (!U && Q && op4 == 5) { kind = 3; stem = "fmls"; }
            else if (!U && Q && op4 == 9) { kind = 3; stem = "fmul"; }
            else if (U && Q && op4 == 9) { kind = 3; stem = "fmulx"; }
            else bad = 1;
        } else if (!U) {
            if (op4 == 8) { kind = 1; stem = "mul"; }
            else if (op4 == 12) { kind = 1; stem = "sqdmulh"; }
            else if (op4 == 13) { kind = 1; stem = "sqrdmulh"; }
            else if (op4 == 2) { kind = 2; stem = "smlal"; }
            else if (op4 == 3) { kind = 2; stem = "sqdmlal"; }
            else if (op4 == 6) { kind = 2; stem = "smlsl"; }
            else if (op4 == 7) { kind = 2; stem = "sqdmlsl"; }
            else if (op4 == 10) { kind = 2; stem = "smull"; }
            else if (op4 == 11) { kind = 2; stem = "sqdmull"; }
            else if (op4 == 15 && sz == 1) { kind = 4; stem = "bfdot"; }
            else if (op4 == 0 && sz == 1) { kind = 6; stem = "fdot"; }
            else if (op4 == 0 && sz == 2) { kind = 6; stem = "fmlal"; }
            else if (op4 == 4 && sz == 2) { kind = 6; stem = "fmlsl"; }
            else if (op4 == 14 && sz == 2) { kind = 6; stem = "sdot"; }
            else if (op4 == 15 && sz == 2) { kind = 6; stem = "usdot"; }
            else if (sz == 2 && op4 == 1) { kind = 3; stem = "fmla"; }
            else if (sz == 2 && op4 == 5) { kind = 3; stem = "fmls"; }
            else if (sz == 2 && op4 == 9) { kind = 3; stem = "fmul"; }
            else bad = 1;
        } else {
            if (op4 == 0) { kind = 1; stem = "mla"; }
            else if (op4 == 4) { kind = 1; stem = "mls"; }
            else if (op4 == 2) { kind = 2; stem = "umlal"; }
            else if (op4 == 6) { kind = 2; stem = "umlsl"; }
            else if (op4 == 10) { kind = 2; stem = "umull"; }
            else if (sz == 2 && op4 == 9) { kind = 3; stem = "fmulx"; }
            else if (sz == 2 && op4 == 8) { kind = 6; stem = "fmlal2"; }
            else if (sz == 2 && op4 == 12) { kind = 6; stem = "fmlsl2"; }
            else if (sz == 2 && op4 == 14) { kind = 6; stem = "udot"; }
            else if ((sz == 1 || sz == 2) && op4 == 13) { kind = 7; stem = "sqrdmlah"; }
            else if ((sz == 1 || sz == 2) && op4 == 15) { kind = 7; stem = "sqrdmlsh"; }
            else if (sz == 1 && op4 == 8) { kind = 6; stem = Q ? "fmlalltt" : "fmlallbt"; }
            else if ((sz == 1 || (sz == 2 && Q)) && (op4 == 1 || op4 == 3 || op4 == 5 || op4 == 7)) { kind = 8; stem = "fcmla"; }
            else bad = 1;
        }
        if (kind == 8) {
            if (sz == 2) { idx = iH; if (iM) bad = 1; }
            else { idx = Q ? ((iH << 1) | iM) : iM; if (!Q && iH) bad = 1; }
        }
        else if (kind == 4) { idx = (iH << 1) | iM; }
        else if (kind == 5) { idx = (iH << 2) | (iM << 1) | iL; Rm &= 15; }
        else if (kind == 6) {
            if (sz == 3 || !strncmp(stem, "fmlall", 6)) { idx = (iH << 3) | (iM << 2) | (iL << 1) | ((w >> 19) & 1); Rm = (w >> 16) & 7; }
            else if ((sz == 1 && !strcmp(stem, "fdot")) || !strcmp(stem, "fmlal") || !strcmp(stem, "fmlsl") || !strcmp(stem, "fmlal2") || !strcmp(stem, "fmlsl2")) { idx = (iH << 2) | (iM << 1) | iL; Rm &= 15; }
            else idx = (iH << 1) | iM;
        }
        else if (sz <= 1) { idx = (iH << 2) | (iM << 1) | iL; Rm &= 15; }
        else if (sz == 2) { idx = (iH << 1) | iM; }
        else { idx = iH; if (iM) bad = 1; }
        if (bad) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        snprintf(xb, sizeof xb, "v%u[%d]", (unsigned)Rm, idx);
        if (scalar) {
            int fsz = kind == 3 && sz == 0 ? 1 : sz;
            char sc = "bhsd"[fsz], dc = "bhsd"[kind == 2 ? sz + 1 : fsz];
            snprintf(db, sizeof db, "%c%u", dc, (unsigned)Rd);
            snprintf(nb, sizeof nb, "%c%u", sc, (unsigned)Rn);
            snprintf(mnb, sizeof mnb, "%s.%c", stem, sc);
        } else if (kind == 2) {
            const char *darr = sz == 1 ? "4s" : "2d";
            snprintf(db, sizeof db, "v%u", (unsigned)Rd);
            snprintf(nb, sizeof nb, "v%u", (unsigned)Rn);
            snprintf(mnb, sizeof mnb, "%s%s.%s", stem, Q ? "2" : "", darr);
        } else if (kind == 4) {
            const char *arr = Q ? "4s" : "2s";
            snprintf(db, sizeof db, "v%u", (unsigned)Rd);
            snprintf(nb, sizeof nb, "v%u", (unsigned)Rn);
            snprintf(mnb, sizeof mnb, "%s.%s", stem, arr);
        } else if (kind == 5) {
            snprintf(db, sizeof db, "v%u", (unsigned)Rd);
            snprintf(nb, sizeof nb, "v%u", (unsigned)Rn);
            snprintf(mnb, sizeof mnb, "%s.4s", stem);
        } else if (kind == 6) { /* dot/fmlal lane: bare mnemonic + operands */
            snprintf(db, sizeof db, "v%u", (unsigned)Rd);
            snprintf(nb, sizeof nb, "v%u", (unsigned)Rn);
            snprintf(mnb, sizeof mnb, "%s", stem);
        } else if (kind == 8) { /* fcmla lane */
            snprintf(db, sizeof db, "v%u", (unsigned)Rd);
            snprintf(nb, sizeof nb, "v%u", (unsigned)Rn);
            snprintf(mnb, sizeof mnb, "%s.%s", stem, sz == 2 ? (Q ? "4s" : "2s") : (Q ? "8h" : "4h"));
        } else {
            const char *arr = sz <= 1 ? (Q ? "8h" : "4h") : (sz == 2 ? (Q ? "4s" : "2s") : "2d");
            snprintf(db, sizeof db, "v%u", (unsigned)Rd);
            snprintf(nb, sizeof nb, "v%u", (unsigned)Rn);
            snprintf(mnb, sizeof mnb, "%s.%s", stem, arr);
        }
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mnb);
        if (kind == 8) snprintf(o->operands, sizeof o->operands, "%s, %s, %s, #%d", db, nb, xb, ((op4 - 1) / 2) * 90);
        else snprintf(o->operands, sizeof o->operands, "%s, %s, %s", db, nb, xb);
        set_text(o); return 4;
    }
    if ((((w >> 24) & 0x9Fu) == 0x0Fu || ((w >> 24) & 0x5Fu) == 0x5Fu) && ((w >> 31) & 1u) == 0u && ((w >> 10) & 1u) == 1u && ((w >> 23) & 1u) == 0u) { /* NEON modified immediate / shift by immediate */
        int Q = (int)((w >> 30) & 1u), U = (int)((w >> 29) & 1u), scalar = ((w >> 28) & 1u) != 0;
        int immh = (int)((w >> 19) & 15u), immb = (int)((w >> 16) & 7u);
        int opc5 = (int)((w >> 11) & 31u), cmode = (int)((w >> 12) & 15u), b11 = (int)((w >> 11) & 1u);
        int Rn = (int)((w >> 5) & 31u), Rd = (int)(w & 31u);
        int t = (immh << 3) | immb;
        int ei = immh >= 8 ? 3 : immh >= 4 ? 2 : immh >= 2 ? 1 : 0; /* esize idx: 8/16/32/64 */
        int esize = ei == 0 ? 8 : ei == 1 ? 16 : ei == 2 ? 32 : 64;
        const char *stem = NULL, *arr = NULL;
        const char *a64[4] = { "8b", "4h", "2s", "1d" };
        const char *a128[4] = { "16b", "8h", "4s", "2d" };
        char mnb[32], opb[96];
        int cls = 0, bad = 0, sh = 0, lsl = 0, msl = 0, imm8 = 0, i;
        switch (opc5) {
        case 0: stem = U ? "ushr" : "sshr"; cls = 1; break;
        case 2: stem = U ? "usra" : "ssra"; cls = 1; break;
        case 4: stem = U ? "urshr" : "srshr"; cls = 1; break;
        case 6: stem = U ? "ursra" : "srsra"; cls = 1; break;
        case 8: if (U) { stem = "sri"; cls = 1; } break;
        case 10: stem = U ? "sli" : "shl"; cls = 2; break;
        case 12: if (U) { stem = "sqshlu"; cls = 2; } break;
        case 14: stem = U ? "uqshl" : "sqshl"; cls = 2; break;
        case 16: stem = U ? "sqshrun" : "shrn"; cls = 3; break;
        case 17: stem = U ? "sqrshrun" : "rshrn"; cls = 3; break;
        case 18: stem = U ? "uqshrn" : "sqshrn"; cls = 3; break;
        case 19: stem = U ? "uqrshrn" : "sqrshrn"; cls = 3; break;
        case 20: if (!scalar) { stem = U ? "ushll" : "sshll"; cls = 4; } break;
        case 28: stem = U ? "ucvtf" : "scvtf"; cls = 5; break;
        case 31: stem = U ? "fcvtzu" : "fcvtzs"; cls = 5; break;
        default: break;
        }
        if (immh == 0) { /* modified immediate */
            imm8 = (int)(((w >> 16) & 7u) << 5) | (int)((w >> 5) & 31u);
            if (scalar) bad = 1;
            else if (cmode == 15) {
                cls = 7;
                if (!U) arr = b11 ? (Q ? "8h" : "4h") : (Q ? "4s" : "2s");
                else if (Q && !b11) arr = "2d";
                if (!arr) bad = 1;
            } else if (b11) bad = 1;
            else if (cmode == 14 && U) cls = 8;
            else {
                cls = 6;
                if (cmode == 14) { arr = Q ? "16b" : "8b"; stem = "movi"; }
                else if (cmode >= 12) { arr = Q ? "4s" : "2s"; stem = U ? "mvni" : "movi"; msl = (cmode - 11) * 8; }
                else if (cmode >= 8) { arr = Q ? "8h" : "4h"; stem = (cmode & 1) ? (U ? "bic" : "orr") : (U ? "mvni" : "movi"); lsl = ((cmode >> 1) & 1) * 8; }
                else { arr = Q ? "4s" : "2s"; stem = (cmode & 1) ? (U ? "bic" : "orr") : (U ? "mvni" : "movi"); lsl = ((cmode & 6) >> 1) * 8; }
            }
        } else {
            if (!stem) bad = 1;
            else if (scalar) {
                if ((cls == 1 || cls == 2) && opc5 != 12 && opc5 != 14 && immh < 8) bad = 1;
                else if (cls == 3 && (immh > 7 || (!U && opc5 < 18))) bad = 1;
                else if (cls == 5 && immh < 2) bad = 1;
            } else {
                if ((cls == 1 || cls == 2 || cls == 5) && esize == 64 && !Q) bad = 1;
                else if ((cls == 3 || cls == 4) && immh > 7) bad = 1;
                else if (cls == 5 && immh < 2) bad = 1;
            }
            if (!bad) {
                sh = (cls == 2 || cls == 4) ? t - esize : 2 * esize - t;
                if (!scalar) {
                    if (cls == 3) { arr = Q ? a128[ei] : a64[ei]; snprintf(mnb, sizeof mnb, "%s%s.%s", stem, Q ? "2" : "", arr); }
                    else if (cls == 4) { arr = a128[ei + 1]; snprintf(mnb, sizeof mnb, "%s%s.%s", stem, Q ? "2" : "", arr); }
                    else { arr = Q ? a128[ei] : a64[ei]; snprintf(mnb, sizeof mnb, "%s.%s", stem, arr); }
                }
            }
        }
        if (bad) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        if (cls == 6) {
            snprintf(mnb, sizeof mnb, "%s.%s", stem, arr);
            if (lsl) snprintf(opb, sizeof opb, "v%u, #0x%x, lsl #%d", (unsigned)Rd, (unsigned)imm8, lsl);
            else if (msl) snprintf(opb, sizeof opb, "v%u, #0x%x, msl #%d", (unsigned)Rd, (unsigned)imm8, msl);
            else snprintf(opb, sizeof opb, "v%u, #0x%x", (unsigned)Rd, (unsigned)imm8);
        } else if (cls == 7) {
            int sg = (imm8 >> 7) & 1, bb = (imm8 >> 6) & 1, cdv = (imm8 >> 4) & 3;
            int E = cdv + 1 - 4 * bb;
            double v = (double)(16 + (imm8 & 15));
            for (i = 0; i < 4 - E; i++) v *= 0.5;
            if (sg) v = -v;
            snprintf(mnb, sizeof mnb, "fmov.%s", arr);
            snprintf(opb, sizeof opb, "v%u, #%.8f", (unsigned)Rd, v);
        } else if (cls == 8) {
            unsigned long long u64 = 0;
            int nb = 7, j;
            char hex[20];
            hex[0] = '\0';
            for (i = 0; i < 8; i++) if ((imm8 >> i) & 1) u64 |= 0xFFULL << (8 * i);
            for (i = 7; i >= 0; i--) if ((u64 >> (8 * i)) & 0xFFULL) { if (i + 1 > nb) nb = i + 1; break; }
            for (j = nb - 1; j >= 0; j--) {
                char tb[4];
                snprintf(tb, sizeof tb, "%02x", (unsigned)((u64 >> (8 * j)) & 0xFFULL));
                snprintf(hex + strlen(hex), sizeof hex - strlen(hex), "%s", tb);
            }
            if (Q) {
                snprintf(mnb, sizeof mnb, "movi.2d");
                if (u64) snprintf(opb, sizeof opb, "v%u, #0x%s", (unsigned)Rd, hex);
                else snprintf(opb, sizeof opb, "v%u, #0000000000000000", (unsigned)Rd);
            } else {
                snprintf(mnb, sizeof mnb, "movi");
                if (u64) snprintf(opb, sizeof opb, "d%u, #0x%s", (unsigned)Rd, hex);
                else snprintf(opb, sizeof opb, "d%u, #0000000000000000", (unsigned)Rd);
            }
        } else if (scalar) {
            const char *ltr = "bhsd";
            char dc = ltr[ei], sc = cls == 3 ? ltr[ei + 1] : dc;
            snprintf(mnb, sizeof mnb, "%s", stem);
            snprintf(opb, sizeof opb, "%c%u, %c%u, #0x%x", dc, (unsigned)Rd, sc, (unsigned)Rn, (unsigned)sh);
        } else {
            snprintf(opb, sizeof opb, "v%u, v%u, #0x%x", (unsigned)Rd, (unsigned)Rn, (unsigned)sh);
        }
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mnb);
        snprintf(o->operands, sizeof o->operands, "%s", opb);
        set_text(o); return 4;
    }
    if (((w >> 27) & 7u) == 5u && ((w >> 26) & 1u) == 0 && (((w >> 23) & 3u) == 1u || ((w >> 23) & 3u) == 2u || ((w >> 23) & 3u) == 3u)) { /* ldp/stp */
        int opc = (w >> 30) & 3, load = (w >> 22) & 1, mode = (w >> 23) & 3;
        int64_t imm7 = sext((w >> 15) & 0x7Fu, 7);
        int sf, scale;
        int64_t offv;
        int rt2 = (w >> 10) & 31;
        const char *mn;
        (void)load;
        if (load && opc == 1) { mn = "ldpsw"; sf = 1; }
        else if (!load && opc == 1) { mn = "stgp"; sf = 1; }
        else if (opc == 3) { mn = load ? "ldtp" : "sttp"; sf = 1; }
        else { mn = load ? "ldp" : "stp"; sf = (opc == 2) ? 1 : 0; }
        scale = (!load && opc == 1) ? 4 : (opc == 2 || opc == 3) ? 3 : 2; /* stgp tags 16 B */
        offv = imm7 * (1 << scale);
        arm_reg(b1, sizeof b1, sf, rd, false);
        arm_reg(b2, sizeof b2, sf, rt2, false);
        arm_reg(b3, sizeof b3, 1, rn, true);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
        fmt_arm_simm(sb, sizeof sb, offv);
        if (mode == 2) { /* signed offset */
            if (offv) snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, %s]", b1, b2, b3, sb);
            else snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", b1, b2, b3);
        } else if (mode == 3) { /* pre-index */
            snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, %s]!", b1, b2, b3, sb);
        } else { /* post-index */
            snprintf(o->operands, sizeof o->operands, "%s, %s, [%s], %s", b1, b2, b3, sb);
        }
        set_text(o); return 4;
    }
    if (((w >> 27) & 7u) == 5u && ((w >> 26) & 1u) == 0 && ((w >> 23) & 3u) == 0u) { /* ldnp/stnp */
        int opc = (w >> 30) & 3, load = (w >> 22) & 1;
        int64_t imm7 = sext((w >> 15) & 0x7Fu, 7);
        int rt2 = (w >> 10) & 31;
        if (opc == 1) {
            o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
        }
        int sf = (opc == 2 || opc == 3) ? 1 : 0;
        int64_t offv = imm7 * (1 << (sf ? 3 : 2));
        arm_reg(b1, sizeof b1, sf, rd, false);
        arm_reg(b2, sizeof b2, sf, rt2, false);
        arm_reg(b3, sizeof b3, 1, rn, true);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", opc == 3 ? (load ? "ldtnp" : "sttnp") : (load ? "ldnp" : "stnp"));
        fmt_arm_simm(sb, sizeof sb, offv);
        if (offv) snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, %s]", b1, b2, b3, sb);
        else snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", b1, b2, b3);
        set_text(o); return 4;
    }
    if (((w >> 27) & 7u) == 5u && ((w >> 26) & 1u) == 1u && ((w >> 25) & 1u) == 0u) { /* FP/SIMD ldp/stp + ldnp/stnp */
        int opc = (w >> 30) & 3, load = (w >> 22) & 1, mode = (w >> 23) & 3;
        int64_t imm7 = sext((w >> 15) & 0x7Fu, 7);
        int rt2 = (w >> 10) & 31;
        int scale;
        int64_t offv;
        scale = opc == 0 ? 2 : opc == 1 ? 3 : 4; /* S / D / Q (+TTNP/TP) */
        offv = imm7 * (1 << scale);
        if (opc == 0) { arm_sreg(b1, sizeof b1, 2, rd); arm_sreg(b2, sizeof b2, 2, rt2); }
        else if (opc == 1) { arm_sreg(b1, sizeof b1, 3, rd); arm_sreg(b2, sizeof b2, 3, rt2); }
        else { arm_qreg(b1, sizeof b1, rd); arm_qreg(b2, sizeof b2, rt2); }
        arm_reg(b3, sizeof b3, 1, rn, true);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", opc == 3 ? (mode == 0 ? (load ? "ldtnp" : "sttnp") : (load ? "ldtp" : "sttp")) : (mode == 0 ? (load ? "ldnp" : "stnp") : (load ? "ldp" : "stp")));
        fmt_arm_simm(sb, sizeof sb, offv);
        if (mode == 2 || (mode == 0 && !offv)) { /* signed offset / ldnp zero */
            if (offv) snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, %s]", b1, b2, b3, sb);
            else snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", b1, b2, b3);
        } else if (mode == 0) { /* ldnp/stnp offset */
            snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, %s]", b1, b2, b3, sb);
        } else if (mode == 3) { /* pre-index */
            snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, %s]!", b1, b2, b3, sb);
        } else { /* post-index */
            snprintf(o->operands, sizeof o->operands, "%s, %s, [%s], %s", b1, b2, b3, sb);
        }
        set_text(o); return 4;
    }
    if (((w >> 23) & 0x3Fu) == 0x24u) { /* logical immediate */
        int sf = (w >> 31) & 1, opc = (w >> 29) & 3;
        int N = (w >> 22) & 1, immr = (w >> 16) & 63, imms = (w >> 10) & 63;
        static const char *const LM[4] = { "and", "orr", "eor", "ands" };
        bool ok = false;
        uint64_t mask = arm_bitmask(sf, N, immr, imms, &ok);
        if (!ok) {
            o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
        }
        arm_reg(b1, sizeof b1, sf, rd, true);
        arm_reg(b2, sizeof b2, sf, rn, false);
        snprintf(ib, sizeof ib, "#0x%llx", (unsigned long long)mask);
        if (opc == 1 && rn == 31 && !arm_bitmask_movz_encodable(mask)) { /* mov bitmask alias; signed imm + decimal suffix */
            char ib2[48];
            int64_t sm = (int64_t)mask;
            if (sm < 0) snprintf(ib2, sizeof ib2, "#-0x%llx ; =%lld", (unsigned long long)(0ull - (uint64_t)sm), (long long)sm);
            else snprintf(ib2, sizeof ib2, "#0x%llx ; =%lld", (unsigned long long)mask, (long long)sm);
            snprintf(o->mnemonic, sizeof o->mnemonic, "mov");
            snprintf(o->operands, sizeof o->operands, "%s, %s", b1, ib2);
        } else if (opc == 3 && rd == 31) {
            snprintf(o->mnemonic, sizeof o->mnemonic, "tst");
            snprintf(o->operands, sizeof o->operands, "%s, %s", b2, ib);
        } else {
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", LM[opc & 3]);
            snprintf(o->operands, sizeof o->operands, "%s, %s, %s", b1, b2, ib);
        }
        set_text(o); return 4;
    }
    if (((w >> 23) & 0x3Fu) == 0x26u) { /* bitfield: always aliased, else .word */
        int sf = (w >> 31) & 1, opc = (w >> 29) & 3, N = (w >> 22) & 1;
        int R = (w >> 16) & 63, S = (w >> 10) & 63;
        int Nn = sf ? 64 : 32;
        if (opc == 3 || N != sf || R >= Nn || S >= Nn) {
            o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
        }
        arm_reg(b1, sizeof b1, sf, rd, false);
        arm_reg(b2, sizeof b2, sf, rn, false);
        arm_reg(b4, sizeof b4, 0, rn, false);
        if (opc == 0) { /* sbfm */
            if (R == 0 && S == 7) { snprintf(o->mnemonic, sizeof o->mnemonic, "sxtb"); snprintf(o->operands, sizeof o->operands, "%s, %s", b1, b4); }
            else if (R == 0 && S == 15) { snprintf(o->mnemonic, sizeof o->mnemonic, "sxth"); snprintf(o->operands, sizeof o->operands, "%s, %s", b1, b4); }
            else if (R == 0 && S == 31 && sf == 1) { snprintf(o->mnemonic, sizeof o->mnemonic, "sxtw"); snprintf(o->operands, sizeof o->operands, "%s, %s", b1, b4); }
            else if (S == Nn - 1) { snprintf(o->mnemonic, sizeof o->mnemonic, "asr"); snprintf(o->operands, sizeof o->operands, "%s, %s, #%d", b1, b2, R); }
            else if (S >= R) { snprintf(o->mnemonic, sizeof o->mnemonic, "sbfx"); snprintf(o->operands, sizeof o->operands, "%s, %s, #%d, #%d", b1, b2, R, S - R + 1); }
            else { snprintf(o->mnemonic, sizeof o->mnemonic, "sbfiz"); snprintf(o->operands, sizeof o->operands, "%s, %s, #%d, #%d", b1, b2, (Nn - R) % Nn, S + 1); }
        } else if (opc == 1) { /* bfm */
            if (S < R) { snprintf(o->mnemonic, sizeof o->mnemonic, "bfi"); snprintf(o->operands, sizeof o->operands, "%s, %s, #%d, #%d", b1, b2, (Nn - R) % Nn, S + 1); }
            else { snprintf(o->mnemonic, sizeof o->mnemonic, "bfxil"); snprintf(o->operands, sizeof o->operands, "%s, %s, #%d, #%d", b1, b2, R, S - R + 1); }
        } else { /* ubfm */
            if (R == 0 && S == 7 && sf == 0) { snprintf(o->mnemonic, sizeof o->mnemonic, "uxtb"); snprintf(o->operands, sizeof o->operands, "%s, %s", b1, b4); }
            else if (R == 0 && S == 15 && sf == 0) { snprintf(o->mnemonic, sizeof o->mnemonic, "uxth"); snprintf(o->operands, sizeof o->operands, "%s, %s", b1, b4); }
            else if (S == Nn - 1) { snprintf(o->mnemonic, sizeof o->mnemonic, "lsr"); snprintf(o->operands, sizeof o->operands, "%s, %s, #%d", b1, b2, R); }
            else if (S == (R - 1 + Nn) % Nn && R != 0) { snprintf(o->mnemonic, sizeof o->mnemonic, "lsl"); snprintf(o->operands, sizeof o->operands, "%s, %s, #%d", b1, b2, (Nn - R) % Nn); }
            else if (S >= R) { snprintf(o->mnemonic, sizeof o->mnemonic, "ubfx"); snprintf(o->operands, sizeof o->operands, "%s, %s, #%d, #%d", b1, b2, R, S - R + 1); }
            else { snprintf(o->mnemonic, sizeof o->mnemonic, "ubfiz"); snprintf(o->operands, sizeof o->operands, "%s, %s, #%d, #%d", b1, b2, (Nn - R) % Nn, S + 1); }
        }
        set_text(o); return 4;
    }
    if (((w >> 24) & 0x1Fu) == 0x1Bu) { /* madd/msub/mul/long/mulh */
        int sf = (w >> 31) & 1, op30 = (w >> 30) & 1, S = (w >> 29) & 1;
        int U = (w >> 23) & 1, H = (w >> 22) & 1, L = (w >> 21) & 1;
        int Rm = (w >> 16) & 31, SUB = (w >> 15) & 1, Ra = (w >> 10) & 31;
        if (op30 || S) {
            o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
        }
        const char *mn = NULL;
        int longop = 0;
        int keepra = 0;
        if (H && L) { /* maddpt/msubpt: sf=1 only, Ra always printed */
            if (!sf || U) {
                o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
            }
            mn = SUB ? "msubpt" : "maddpt";
            keepra = 1;
        } else if (H) {
            if (L || SUB || Ra != 31 || sf == 0) {
                o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
            }
            mn = U ? "umulh" : "smulh";
        } else if (L) {
            if (sf == 0) {
                o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
            }
            longop = 1;
            if (Ra == 31) mn = !U ? (!SUB ? "smull" : "smnegl") : (!SUB ? "umull" : "umnegl");
            else mn = !U ? (!SUB ? "smaddl" : "smsubl") : (!SUB ? "umaddl" : "umsubl");
        } else {
            if (U) {
                o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
            }
            if (Ra == 31) mn = !SUB ? "mul" : "mneg";
            else mn = !SUB ? "madd" : "msub";
        }
        arm_reg(b1, sizeof b1, longop ? 1 : sf, rd, false);
        arm_reg(b2, sizeof b2, longop ? 0 : sf, rn, false);
        arm_reg(b3, sizeof b3, longop ? 0 : sf, Rm, false);
        arm_reg(b4, sizeof b4, longop ? 1 : sf, Ra, false);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
        if (Ra == 31 && !keepra) snprintf(o->operands, sizeof o->operands, "%s, %s, %s", b1, b2, b3);
        else snprintf(o->operands, sizeof o->operands, "%s, %s, %s, %s", b1, b2, b3, b4);
        set_text(o); return 4;
    }
    if (((w >> 24) & 0x1Fu) == 0x1Au) { /* data-proc reg: csel/ccmp/adc/2src/1src/PAC/rmif */
        int sf = (w >> 31) & 1, op = (w >> 30) & 1, S = (w >> 29) & 1;
        int b23 = (w >> 23) & 1, b22 = (w >> 22) & 1, b21 = (w >> 21) & 1;
        int Rm = (w >> 16) & 31, op2 = (w >> 10) & 63;
        int cond = (w >> 12) & 15, bit11 = (w >> 11) & 1, bit10 = (w >> 10) & 1;
        arm_reg(b1, sizeof b1, sf, rd, false);
        arm_reg(b2, sizeof b2, sf, rn, false);
        arm_reg(b3, sizeof b3, sf, Rm, false);
        if (S == 1 && b23 == 0 && b22 == 1 && b21 == 0) { /* ccmp/ccmn */
            int bit4 = (w >> 4) & 1;
            if (bit10 || bit4) {
                o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
            }
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", op ? "ccmp" : "ccmn");
            snprintf(ib, sizeof ib, "#0x%x", w & 15);
            if (bit11) snprintf(o->operands, sizeof o->operands, "%s, #0x%x, %s, %s", b2, Rm, ib, COND[cond & 15]);
            else snprintf(o->operands, sizeof o->operands, "%s, %s, %s, %s", b2, b3, ib, COND[cond & 15]);
            set_text(o); return 4;
        }
        if ((w & 0xFFE0FC00u) == (0x1A000000u | ((uint32_t)sf << 31) | ((uint32_t)op << 30) | ((uint32_t)S << 29))) {
            const char *mn = !op ? (!S ? "adc" : "adcs") : (!S ? "sbc" : "sbcs");
            if (op && rn == 31) {
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", S ? "ngcs" : "ngc");
                snprintf(o->operands, sizeof o->operands, "%s, %s", b1, b3);
            } else {
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
                snprintf(o->operands, sizeof o->operands, "%s, %s, %s", b1, b2, b3);
            }
            set_text(o); return 4;
        }
        if (sf == 1 && op == 0 && S == 1 && b23 == 1 && b22 == 1 && b21 == 0 && op2 == 0) { /* subps */
            arm_reg(b2, sizeof b2, 1, rn, true);
            arm_reg(b3, sizeof b3, 1, Rm, true);
            snprintf(o->mnemonic, sizeof o->mnemonic, "subps");
            snprintf(o->operands, sizeof o->operands, "%s, %s, %s", b1, b2, b3);
            set_text(o); return 4;
        }
        if (sf == 1 && !S && !b23 && !b22 && !b21 && op2 >= 8 && op2 <= 15) { /* addpt (op=0) / subpt (op=1) */
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", op ? "subpt" : "addpt");
            if (op2 > 8) snprintf(o->operands, sizeof o->operands, "%s, %s, %s, lsl #%d", b1, b2, b3, op2 - 8);
            else snprintf(o->operands, sizeof o->operands, "%s, %s, %s", b1, b2, b3);
            set_text(o); return 4;
        }
        if (S == 1 && op == 0) { /* rmif (bare) or reserved */
            int bit4 = (w >> 4) & 1;
            if (sf == 1 && b23 == 0 && b22 == 0 && b21 == 0 && (op2 & 0x1E) == 0 && (op2 & 1) == 1 && !bit4) {
                snprintf(o->mnemonic, sizeof o->mnemonic, "rmif");
                o->operands[0] = '\0';
                set_text(o); return 4;
            }
            o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
        }
        if (S == 0 && b23 == 1 && b22 == 0 && b21 == 0) { /* conditional select */
            if (bit11) {
                o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
            }
            int inv = cond ^ 1;
            if (!op && !bit10) {
                snprintf(o->mnemonic, sizeof o->mnemonic, "csel");
                snprintf(o->operands, sizeof o->operands, "%s, %s, %s, %s", b1, b2, b3, COND[cond & 15]);
            } else if (!op && bit10) {
                if (rn == 31 && Rm == 31) {
                    snprintf(o->mnemonic, sizeof o->mnemonic, "cset");
                    snprintf(o->operands, sizeof o->operands, "%s, %s", b1, COND[inv & 15]);
                } else if (Rm == rn) {
                    snprintf(o->mnemonic, sizeof o->mnemonic, "cinc");
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s", b1, b2, COND[inv & 15]);
                } else {
                    snprintf(o->mnemonic, sizeof o->mnemonic, "csinc");
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s, %s", b1, b2, b3, COND[cond & 15]);
                }
            } else if (op && !bit10) {
                if (rn == 31 && Rm == 31) {
                    snprintf(o->mnemonic, sizeof o->mnemonic, "csetm");
                    snprintf(o->operands, sizeof o->operands, "%s, %s", b1, COND[inv & 15]);
                } else if (Rm == rn) {
                    snprintf(o->mnemonic, sizeof o->mnemonic, "cinv");
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s", b1, b2, COND[inv & 15]);
                } else {
                    snprintf(o->mnemonic, sizeof o->mnemonic, "csinv");
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s, %s", b1, b2, b3, COND[cond & 15]);
                }
            } else {
                if (Rm == rn && rn != 31) {
                    snprintf(o->mnemonic, sizeof o->mnemonic, "cneg");
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s", b1, b2, COND[inv & 15]);
                } else {
                    snprintf(o->mnemonic, sizeof o->mnemonic, "csneg");
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s, %s", b1, b2, b3, COND[cond & 15]);
                }
            }
            set_text(o); return 4;
        }
        if (S == 0 && b23 == 1 && b22 == 1 && b21 == 0) {
            if (op == 0) { /* 2-src + crc + minmax + shifts + pacga + MTE */
                const char *mn = NULL;
                if (op2 == 0) { if (sf == 1) mn = "subp"; }
                else if (op2 == 2) mn = "udiv";
                else if (op2 == 3) mn = "sdiv";
                else if (op2 == 4) { if (sf == 1) mn = "irg"; }
                else if (op2 == 5) { if (sf == 1) mn = "gmi"; }
                else if (op2 == 8) mn = "lsl";
                else if (op2 == 9) mn = "lsr";
                else if (op2 == 10) mn = "asr";
                else if (op2 == 11) mn = "ror";
                else if (op2 == 12) { if (sf == 1) mn = "pacga"; }
                else if (op2 >= 16 && op2 <= 23) {
                    static const char *const CRC[8] = { "crc32b", "crc32h", "crc32w", "crc32x", "crc32cb", "crc32ch", "crc32cw", "crc32cx" };
                    int wide = (op2 == 19 || op2 == 23);
                    if (sf == wide) mn = CRC[op2 - 16];
                } else if (op2 == 24) mn = "smax";
                else if (op2 == 25) mn = "umax";
                else if (op2 == 26) mn = "smin";
                else if (op2 == 27) mn = "umin";
                if (!mn) {
                    o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                }
                if (op2 == 0 || op2 == 4 || op2 == 5) { /* MTE sp/omit rules */
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
                    if (op2 == 4) { /* irg Xd|SP, Xn|SP, [Xm] */
                        arm_reg(b1, sizeof b1, 1, rd, true);
                        arm_reg(b2, sizeof b2, 1, rn, true);
                        if (Rm == 31) snprintf(o->operands, sizeof o->operands, "%s, %s", b1, b2);
                        else {
                            arm_reg(b3, sizeof b3, 1, Rm, false);
                            snprintf(o->operands, sizeof o->operands, "%s, %s, %s", b1, b2, b3);
                        }
                    } else if (op2 == 5) { /* gmi Xd, Xn|SP, Xm */
                        arm_reg(b2, sizeof b2, 1, rn, true);
                        snprintf(o->operands, sizeof o->operands, "%s, %s, %s", b1, b2, b3);
                    } else { /* subp Xd, Xn|SP, Xm|SP */
                        arm_reg(b2, sizeof b2, 1, rn, true);
                        arm_reg(b3, sizeof b3, 1, Rm, true);
                        snprintf(o->operands, sizeof o->operands, "%s, %s, %s", b1, b2, b3);
                    }
                    set_text(o); return 4;
                }
                if (op2 >= 16 && op2 <= 23) {
                    int wide = (op2 == 19 || op2 == 23);
                    arm_reg(b4, sizeof b4, 0, rd, false);
                    arm_reg(b1, sizeof b1, 0, rn, false);
                    arm_reg(b2, sizeof b2, wide ? 1 : 0, Rm, false);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s", b4, b1, b2);
                } else {
                    if (op2 == 12) arm_reg(b3, sizeof b3, 1, Rm, true); /* pacga Xm is sp-class */
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s", b1, b2, b3);
                }
                set_text(o); return 4;
            } else { /* 1-src + PAC */
                if (Rm == 0 && op2 <= 8) {
                    const char *mn = NULL;
                    if (op2 == 0) mn = "rbit";
                    else if (op2 == 1) mn = "rev16";
                    else if (op2 == 2) mn = sf ? "rev32" : "rev";
                    else if (op2 == 3) { if (sf) mn = "rev"; }
                    else if (op2 == 4) mn = "clz";
                    else if (op2 == 5) mn = "cls";
                    else if (op2 == 6) mn = "ctz";
                    else if (op2 == 7) mn = "cnt";
                    else if (op2 == 8) mn = "abs";
                    if (!mn) {
                        o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                    }
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
                    snprintf(o->operands, sizeof o->operands, "%s, %s", b1, b2);
                    set_text(o); return 4;
                }
                if (Rm == 1 && op2 <= 7 && sf == 1) {
                    static const char *const P[8] = { "pacia", "pacib", "pacda", "pacdb", "autia", "autib", "autda", "autdb" };
                    arm_reg(b4, sizeof b4, 1, rn, true);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", P[op2]);
                    snprintf(o->operands, sizeof o->operands, "%s, %s", b1, b4);
                    set_text(o); return 4;
                }
                if ((op2 >= 8 && op2 <= 9) || (op2 >= 12 && op2 <= 13) || (op2 >= 16 && op2 <= 17)) {
                    static const char *const Z[18] = { NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, "paciza", "pacizb", NULL, NULL, "autiza", "autizb", NULL, NULL, "xpaci", "xpacd" };
                    if (Rm == 1 && rn == 31 && sf == 1 && Z[op2]) {
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", Z[op2]);
                        snprintf(o->operands, sizeof o->operands, "%s", b1);
                        set_text(o); return 4;
                    }
                }
                o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
            }
        }
        o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
    }
    { /* scalar FP: top byte 1E/1F/9E/9F only (excludes V=1 loads at 5E/5F etc.) */
        uint32_t top = (w >> 24) & 0xFFu;
        if (top == 0x1Eu || top == 0x1Fu || top == 0x9Eu || top == 0x9Fu) {
            int sf = (w >> 31) & 1, ty = (w >> 22) & 3, M = (w >> 21) & 1;
            int Rm = (w >> 16) & 31, o0 = (w >> 15) & 1, op2 = (w >> 10) & 63;
            int Ra = (w >> 10) & 31, cond = (w >> 12) & 15, bit24 = (w >> 24) & 1;
            char f1[8], f2[8], f3[8], f4[8];
            if (top == 0x9Eu && sf && ty == 2 && M && (Rm == 14 || Rm == 15) && op2 == 0) { /* fmov.d lane <-> GP */
                char gb[8], vb[16];
                arm_reg(gb, sizeof gb, 1, Rm == 14 ? rd : rn, false);
                snprintf(vb, sizeof vb, "v%u[1]", (unsigned)(Rm == 14 ? rn : rd));
                snprintf(o->mnemonic, sizeof o->mnemonic, "fmov.d");
                if (Rm == 14) snprintf(o->operands, sizeof o->operands, "%s, %s", gb, vb);
                else snprintf(o->operands, sizeof o->operands, "%s, %s", vb, gb);
                set_text(o); return 4;
            }
            if (ty == 2) {
                o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
            }
            arm_freg(f1, sizeof f1, ty, rd);
            arm_freg(f2, sizeof f2, ty, rn);
            arm_freg(f3, sizeof f3, ty, Rm);
            arm_freg(f4, sizeof f4, ty, Ra);
            if (bit24 == 1) { /* fused multiply-add; sf must be 0 */
                const char *mn = NULL;
                if (sf) {
                    o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                }
                if (!M && !o0) mn = "fmadd";
                else if (!M && o0) mn = "fmsub";
                else if (M && !o0) mn = "fnmadd";
                else mn = "fnmsub";
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
                snprintf(o->operands, sizeof o->operands, "%s, %s, %s, %s", f1, f2, f3, f4);
                set_text(o); return 4;
            }
            if (!M) { /* fixed-point convert: Rm selects, op2 = scale, fbits = 64-scale */
                const char *mn = Rm == 2 ? "scvtf" : Rm == 3 ? "ucvtf" : Rm == 24 ? "fcvtzs" : Rm == 25 ? "fcvtzu" : NULL;
                int fbits = 64 - op2;
                if (!mn || (sf == 0 && op2 < 32)) {
                    o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                }
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
                if (Rm == 2 || Rm == 3) {
                    arm_reg(b3, sizeof b3, sf, rn, false);
                    snprintf(o->operands, sizeof o->operands, "%s, %s, #0x%x", f1, b3, fbits);
                } else {
                    arm_reg(b3, sizeof b3, sf, rd, false);
                    snprintf(o->operands, sizeof o->operands, "%s, %s, #0x%x", b3, f2, fbits);
                }
                set_text(o); return 4;
            }
            if (!sf && (op2 & 7) == 4 && rn == 0) { /* fmov immediate */
                int imm8 = (w >> 13) & 0xFF;
                snprintf(o->mnemonic, sizeof o->mnemonic, "fmov");
                snprintf(o->operands, sizeof o->operands, "%s, #%.8f", f1, arm_vfpexpand(imm8));
                set_text(o); return 4;
            }
            if ((op2 & 3) == 1) { /* fccmp/fccmpe, E=bit4 (any o0: cond spans bit15) */
                if (sf) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", ((w >> 4) & 1) ? "fccmpe" : "fccmp");
                snprintf(o->operands, sizeof o->operands, "%s, %s, #0x%x, %s", f2, f3, w & 15u, COND[cond & 15]);
                set_text(o); return 4;
            }
            if (op2 == 16 || op2 == 48) { /* 1-src by (Rm,op2>>5); Rm=2/3 is fcvt (any o0) */
                if (Rm == 2 || Rm == 3) {
                    if (sf) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                    if (Rm == 3 && op2 == 16 && ty == 1) { /* bfcvt */
                        arm_freg(b3, sizeof b3, 3, rd);
                        arm_sreg(b4, sizeof b4, 2, rn);
                        snprintf(o->mnemonic, sizeof o->mnemonic, "bfcvt");
                        snprintf(o->operands, sizeof o->operands, "%s, %s", b3, b4);
                        set_text(o); return 4;
                    }
                    int dst = Rm == 2 ? (op2 == 16 ? 0 : 1) : 3;
                    if ((Rm == 3 && op2 != 48) || dst == ty) {
                        o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                    }
                    arm_freg(b3, sizeof b3, dst, rd);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "fcvt");
                    snprintf(o->operands, sizeof o->operands, "%s, %s", b3, f2);
                    set_text(o); return 4;
                }
                const char *mn1 = NULL;
                int hi = op2 >> 5;
                switch (Rm) {
                case 0: mn1 = hi ? "fabs" : "fmov"; break;
                case 1: mn1 = hi ? "fsqrt" : "fneg"; break;
                case 4: mn1 = hi ? "frintp" : "frintn"; break;
                case 5: mn1 = hi ? "frintz" : "frintm"; break;
                case 6: if (!hi) mn1 = "frinta"; break;
                case 7: mn1 = hi ? "frinti" : "frintx"; break;
                case 8: if (ty != 3) mn1 = hi ? "frint32x" : "frint32z"; break;
                case 9: if (ty != 3) mn1 = hi ? "frint64x" : "frint64z"; break;
                default: break;
                }
                if (!mn1 || sf) {
                    o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                }
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn1);
                snprintf(o->operands, sizeof o->operands, "%s, %s", f1, f2);
                set_text(o); return 4;
            }
            if ((op2 & 3) == 3) { /* fcsel (any o0: cond spans bit15) */
                if (sf) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                snprintf(o->mnemonic, sizeof o->mnemonic, "fcsel");
                snprintf(o->operands, sizeof o->operands, "%s, %s, %s, %s", f1, f2, f3, COND[cond & 15]);
                set_text(o); return 4;
            }
            if (M && o0 && (op2 & 3) == 2 && ((op2 >> 2) & 7) == 0) { /* fnmul */
                snprintf(o->mnemonic, sizeof o->mnemonic, "fnmul");
                snprintf(o->operands, sizeof o->operands, "%s, %s, %s", f1, f2, f3);
                set_text(o); return 4;
            }
            if (!o0) {
                if ((op2 & 3) == 2) { /* 3-register */
                    static const char *const T[8] = { "fmul", "fdiv", "fadd", "fsub", "fmax", "fmin", "fmaxnm", "fminnm" };
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", T[op2 >> 2]);
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s", f1, f2, f3);
                    set_text(o); return 4;
                }
                if (op2 == 8) { /* fcmp/fcmpe: E=bit4, #0.0=bit3, bits2-0 zero */
                    if (w & 7u) {
                        o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                    }
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", ((w >> 4) & 1) ? "fcmpe" : "fcmp");
                    if ((w >> 3) & 1) snprintf(o->operands, sizeof o->operands, "%s, #0.0", f2);
                    else snprintf(o->operands, sizeof o->operands, "%s, %s", f2, f3);
                    set_text(o); return 4;
                }
                if (op2 == 0) { /* int convert / fmov GP / fjcvtzs */
                    if (Rm == 30) {
                        if (sf || ty != 1) {
                            o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                        }
                        arm_reg(b3, sizeof b3, 0, rd, false);
                        snprintf(o->mnemonic, sizeof o->mnemonic, "fjcvtzs");
                        snprintf(o->operands, sizeof o->operands, "%s, %s", b3, f2);
                        set_text(o); return 4;
                    }
                    if (Rm == 6 || Rm == 7) {
                        if ((ty == 0 && sf == 1) || (ty == 1 && sf == 0)) {
                            o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                        }
                        snprintf(o->mnemonic, sizeof o->mnemonic, "fmov");
                        if (Rm == 6) {
                            arm_reg(b3, sizeof b3, sf, rd, false);
                            snprintf(o->operands, sizeof o->operands, "%s, %s", b3, f2);
                        } else {
                            arm_reg(b3, sizeof b3, sf, rn, false);
                            snprintf(o->operands, sizeof o->operands, "%s, %s", f1, b3);
                        }
                        set_text(o); return 4;
                    }
                    const char *mn = NULL;
                    bool tofp = false, fpfix = false, fpsrc = false;
                    switch (Rm) {
                    case 0: mn = "fcvtns"; break;
                    case 1: mn = "fcvtnu"; break;
                    case 2: mn = "scvtf"; tofp = true; break;
                    case 3: mn = "ucvtf"; tofp = true; break;
                    case 4: mn = "fcvtas"; break;
                    case 5: mn = "fcvtau"; break;
                    case 8: mn = "fcvtps"; break;
                    case 9: mn = "fcvtpu"; break;
                    case 10: mn = "fcvtns"; fpfix = true; break;
                    case 11: mn = "fcvtnu"; fpfix = true; break;
                    case 16: mn = "fcvtms"; break;
                    case 17: mn = "fcvtmu"; break;
                    case 18: mn = "fcvtps"; fpfix = true; break;
                    case 19: mn = "fcvtpu"; fpfix = true; break;
                    case 20: mn = "fcvtms"; fpfix = true; break;
                    case 21: mn = "fcvtmu"; fpfix = true; break;
                    case 22: mn = "fcvtzs"; fpfix = true; break;
                    case 23: mn = "fcvtzu"; fpfix = true; break;
                    case 24: mn = "fcvtzs"; break;
                    case 25: mn = "fcvtzu"; break;
                    case 26: mn = "fcvtas"; fpfix = true; break;
                    case 27: mn = "fcvtau"; fpfix = true; break;
                    case 28: mn = "scvtf"; fpsrc = true; break;
                    case 29: mn = "ucvtf"; fpsrc = true; break;
                    default: break;
                    }
                    if (!mn) {
                        o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                    }
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
                    if (fpfix || fpsrc) {
                        if ((ty == 0 && sf == 0) || (ty == 1 && sf == 1)) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                        if (fpfix) {
                            arm_freg(b3, sizeof b3, sf ? 1 : 0, rd);
                            snprintf(o->operands, sizeof o->operands, "%s, %s", b3, f2);
                        } else {
                            arm_freg(b3, sizeof b3, sf ? 1 : 0, rn);
                            snprintf(o->operands, sizeof o->operands, "%s, %s", f1, b3);
                        }
                    } else if (tofp) {
                        arm_reg(b3, sizeof b3, sf, rn, false);
                        snprintf(o->operands, sizeof o->operands, "%s, %s", f1, b3);
                    } else {
                        arm_reg(b3, sizeof b3, sf, rd, false);
                        snprintf(o->operands, sizeof o->operands, "%s, %s", b3, f2);
                    }
                    set_text(o); return 4;
                }
                o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
            }
            o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
        }
    }
    { /* scalar 3-same: tops 5E/7E */
        uint32_t stop = (w >> 24) & 0xFFu;
        if (stop == 0x5Eu || stop == 0x7Eu) {
            int U = (w >> 29) & 1, sz = (w >> 22) & 3, b21 = (w >> 21) & 1;
            int Rm = (w >> 16) & 31, op6 = (w >> 10) & 63;
            int two = 0, zero = 0, fzero = 0, lng = 0, fp = 0, narrow = 0, sesz = -1;
            int dsz = sz;
            const char *mn = NULL;
            char d1[8], d2[8], d3[8];
            if (stop == 0x5E) { /* SHA crypto three-reg/two-reg forms */
                if (sz == 0 && !b21 && (op6 == 0x00 || op6 == 0x04 || op6 == 0x08 || op6 == 0x0C || op6 == 0x10 || op6 == 0x14 || op6 == 0x18)) {
                    const char *smn = op6 == 0x00 ? "sha1c.4s" : op6 == 0x04 ? "sha1p.4s" : op6 == 0x08 ? "sha1m.4s" : op6 == 0x0C ? "sha1su0.4s" : op6 == 0x10 ? "sha256h.4s" : op6 == 0x14 ? "sha256h2.4s" : "sha256su1.4s";
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", smn);
                    if (op6 == 0x10 || op6 == 0x14)
                        snprintf(o->operands, sizeof o->operands, "q%u, q%u, v%u", (unsigned)rd, (unsigned)rn, (unsigned)Rm);
                    else if (op6 == 0x0C || op6 == 0x18)
                        snprintf(o->operands, sizeof o->operands, "v%u, v%u, v%u", (unsigned)rd, (unsigned)rn, (unsigned)Rm);
                    else
                        snprintf(o->operands, sizeof o->operands, "q%u, s%u, v%u", (unsigned)rd, (unsigned)rn, (unsigned)Rm);
                    set_text(o); return 4;
                }
                if (sz == 0 && b21 && Rm == 8 && (op6 == 0x02 || op6 == 0x06 || op6 == 0x0A)) {
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", op6 == 0x02 ? "sha1h" : op6 == 0x06 ? "sha1su1.4s" : "sha256su0.4s");
                    if (op6 == 0x02)
                        snprintf(o->operands, sizeof o->operands, "s%u, s%u", (unsigned)rd, (unsigned)rn);
                    else
                        snprintf(o->operands, sizeof o->operands, "v%u, v%u", (unsigned)rd, (unsigned)rn);
                    set_text(o); return 4;
                }
            }
            if (b21) {
                if (Rm == 16 && (op6 == 0x32 || op6 == 0x36 || op6 == 0x3E)) { /* scalar pairwise */
                    int pdsz = !U ? 1 : ((sz & 1) ? 3 : 2);
                    const char *pmn = NULL;
                    if (op6 == 0x36 && (U ? sz <= 1 : sz == 0)) pmn = !U ? "faddp.2h" : (sz ? "faddp.2d" : "faddp.2s");
                    else if (op6 == 0x32) pmn = !U ? (sz == 0 ? "fmaxnmp.2h" : sz == 2 ? "fminnmp.2h" : NULL) : (sz == 0 ? "fmaxnmp.2s" : sz == 1 ? "fmaxnmp.2d" : sz == 2 ? "fminnmp.2s" : "fminnmp.2d");
                    else if (op6 == 0x3E) pmn = !U ? (sz == 0 ? "fmaxp.2h" : sz == 2 ? "fminp.2h" : NULL) : (sz == 0 ? "fmaxp.2s" : sz == 1 ? "fmaxp.2d" : sz == 2 ? "fminp.2s" : "fminp.2d");
                    if (pmn) {
                        arm_sreg(d1, sizeof d1, pdsz, rd);
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", pmn);
                        snprintf(o->operands, sizeof o->operands, "%s, v%u", d1, (unsigned)rn);
                        set_text(o); return 4;
                    }
                }
                if (Rm == 1) { /* scalar unary/convert (wins over 3-same #0 forms) */
                    if (!U) {
                        if (op6 == 0x12 && sz < 3) { mn = "sqxtn"; narrow = 1; }
                        else if (op6 == 0x2A) { mn = sz <= 1 ? "fcvtns" : "fcvtps"; fp = 1; }
                        else if (op6 == 0x2E) { mn = sz <= 1 ? "fcvtms" : "fcvtzs"; fp = 1; }
                        else if (op6 == 0x32 && sz <= 1) { mn = "fcvtas"; fp = 1; }
                        else if (op6 == 0x36) { mn = sz <= 1 ? "scvtf" : "frecpe"; fp = 1; }
                        else if (op6 == 0x3E && sz >= 2) { mn = "frecpx"; fp = 1; }
                    } else {
                        if (op6 == 0x0A && sz < 3) { mn = "sqxtun"; narrow = 1; }
                        else if (op6 == 0x12 && sz < 3) { mn = "uqxtn"; narrow = 1; }
                        else if (op6 == 0x1A && sz == 1) { mn = "fcvtxn"; dsz = 2; sesz = 3; }
                        else if (op6 == 0x2A) { mn = sz <= 1 ? "fcvtnu" : "fcvtpu"; fp = 1; }
                        else if (op6 == 0x2E) { mn = sz <= 1 ? "fcvtmu" : "fcvtzu"; fp = 1; }
                        else if (op6 == 0x32 && sz <= 1) { mn = "fcvtau"; fp = 1; }
                        else if (op6 == 0x36) { mn = sz <= 1 ? "ucvtf" : "frsqrte"; fp = 1; }
                    }
                    if (mn) two = 1;
                }
                if (!mn && Rm == 25 && (sz & 1)) { /* FP16 scalar converts */
                    if (!U) {
                        if (op6 == 0x2A) mn = sz == 1 ? "fcvtns" : "fcvtps";
                        else if (op6 == 0x2E) mn = sz == 1 ? "fcvtms" : "fcvtzs";
                        else if (op6 == 0x32 && sz == 1) mn = "fcvtas";
                        else if (op6 == 0x36) mn = sz == 1 ? "scvtf" : "frecpe";
                        else if (op6 == 0x3E && sz == 3) mn = "frecpx";
                    } else {
                        if (op6 == 0x2A) mn = sz == 1 ? "fcvtnu" : "fcvtpu";
                        else if (op6 == 0x2E) mn = sz == 1 ? "fcvtmu" : "fcvtzu";
                        else if (op6 == 0x32 && sz == 1) mn = "fcvtau";
                        else if (op6 == 0x36) mn = sz == 1 ? "ucvtf" : "frsqrte";
                    }
                    if (mn) { two = 1; dsz = 1; sesz = 1; }
                }
                if (!mn && Rm == 24 && sz == 3) { /* FP16 scalar #0.0 compares */
                    if (!U) {
                        if (op6 == 0x32) mn = "fcmgt";
                        else if (op6 == 0x36) mn = "fcmeq";
                        else if (op6 == 0x3A) mn = "fcmlt";
                    } else {
                        if (op6 == 0x32) mn = "fcmge";
                        else if (op6 == 0x36) mn = "fcmle";
                    }
                    if (mn) { fzero = 1; dsz = 1; sesz = 1; }
                }
                if (!mn && !U && Rm == 17 && sz == 3 && op6 == 0x2E) { /* addp.2d scalar pairwise */
                    arm_sreg(d1, sizeof d1, 3, rd);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "addp.2d");
                    snprintf(o->operands, sizeof o->operands, "%s, v%u", d1, (unsigned)rn);
                    set_text(o); return 4;
                }
                if (!mn && !U) {
                    if (op6 == 0x03) mn = "sqadd";
                    else if (op6 == 0x0B) mn = "sqsub";
                    else if (op6 == 0x0D && sz == 3) mn = "cmgt";
                    else if (op6 == 0x0E && Rm == 0) { mn = "suqadd"; two = 1; }
                    else if (op6 == 0x0F && sz == 3) mn = "cmge";
                    else if (op6 == 0x11 && sz == 3) mn = "sshl";
                    else if (op6 == 0x13) mn = "sqshl";
                    else if (op6 == 0x15 && sz == 3) mn = "srshl";
                    else if (op6 == 0x17) mn = "sqrshl";
                    else if (op6 == 0x1E && Rm == 0) { mn = "sqabs"; two = 1; }
                    else if (op6 == 0x21 && sz == 3) mn = "add";
                    else if (op6 == 0x22 && sz == 3 && Rm == 0) { mn = "cmgt"; zero = 1; }
                    else if (op6 == 0x23 && sz == 3) mn = "cmtst";
                    else if (op6 == 0x24 && sz >= 1 && sz <= 2) { mn = "sqdmlal"; lng = 1; }
                    else if (op6 == 0x26 && sz == 3 && Rm == 0) { mn = "cmeq"; zero = 1; }
                    else if (op6 == 0x2A && sz == 3 && Rm == 0) { mn = "cmlt"; zero = 1; }
                    else if (op6 == 0x2C && sz >= 1 && sz <= 2) { mn = "sqdmlsl"; lng = 1; }
                    else if (op6 == 0x2D && sz >= 1 && sz <= 2) mn = "sqdmulh";
                    else if (op6 == 0x2E && sz == 3 && Rm == 0) { mn = "abs"; two = 1; }
                    else if (op6 == 0x32 && sz >= 2 && Rm == 0) { mn = "fcmgt"; fzero = 1; fp = 1; }
                    else if (op6 == 0x34 && sz >= 1 && sz <= 2) { mn = "sqdmull"; lng = 1; }
                    else if (op6 == 0x36 && sz >= 2 && Rm == 0) { mn = "fcmeq"; fzero = 1; fp = 1; }
                    else if (op6 == 0x37 && sz <= 1) { mn = "fmulx"; fp = 1; }
                    else if (op6 == 0x39 && sz <= 1) { mn = "fcmeq"; fp = 1; }
                    else if (op6 == 0x3A && sz >= 2 && Rm == 0) { mn = "fcmlt"; fzero = 1; fp = 1; }
                    else if (op6 == 0x3F) { mn = sz <= 1 ? "frecps" : "frsqrts"; fp = 1; }
                } else if (!mn) {
                    if (op6 == 0x03) mn = "uqadd";
                    else if (op6 == 0x0B) mn = "uqsub";
                    else if (op6 == 0x0D && sz == 3) mn = "cmhi";
                    else if (op6 == 0x0E && Rm == 0) { mn = "usqadd"; two = 1; }
                    else if (op6 == 0x0F && sz == 3) mn = "cmhs";
                    else if (op6 == 0x11 && sz == 3) mn = "ushl";
                    else if (op6 == 0x13) mn = "uqshl";
                    else if (op6 == 0x15 && sz == 3) mn = "urshl";
                    else if (op6 == 0x17) mn = "uqrshl";
                    else if (op6 == 0x1E && Rm == 0) { mn = "sqneg"; two = 1; }
                    else if (op6 == 0x21 && sz == 3) mn = "sub";
                    else if (op6 == 0x22 && sz == 3 && Rm == 0) { mn = "cmge"; zero = 1; }
                    else if (op6 == 0x23 && sz == 3) mn = "cmeq";
                    else if (op6 == 0x26 && sz == 3 && Rm == 0) { mn = "cmle"; zero = 1; }
                    else if (op6 == 0x2D && sz >= 1 && sz <= 2) mn = "sqrdmulh";
                    else if (op6 == 0x2E && sz == 3 && Rm == 0) { mn = "neg"; two = 1; }
                    else if (op6 == 0x32 && sz >= 2 && Rm == 0) { mn = "fcmge"; fzero = 1; fp = 1; }
                    else if (op6 == 0x35 && sz >= 2) { mn = "fabd"; fp = 1; }
                    else if (op6 == 0x36 && sz >= 2 && Rm == 0) { mn = "fcmle"; fzero = 1; fp = 1; }
                    else if (op6 == 0x39) { mn = sz <= 1 ? "fcmge" : "fcmgt"; fp = 1; }
                    else if (op6 == 0x3B) { mn = sz <= 1 ? "facge" : "facgt"; fp = 1; }
                }
                if (fp) dsz = (sz & 1) ? 3 : 2;
                else if (lng) dsz = sz + 1;
            } else if (!U && sz == 0 && op6 == 0x01) { /* mov element to scalar: Rm=imm5 */
                int esz = arm_ctz5(Rm), idx;
                if (esz < 0 || esz > 3) {
                    o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                }
                idx = Rm >> (esz + 1);
                arm_sreg(d1, sizeof d1, esz, rd);
                snprintf(o->mnemonic, sizeof o->mnemonic, "mov");
                snprintf(o->operands, sizeof o->operands, "%s, v%u[%d]", d1, (unsigned)rn, idx);
                set_text(o); return 4;
            } else { /* FP16 scalar mirror: odd sz, h regs */
                if (!U) {
                    if (op6 == 0x07 && sz == 1) mn = "fmulx";
                    else if (op6 == 0x09 && sz == 1) mn = "fcmeq";
                    else if (op6 == 0x0F && sz == 1) mn = "frecps";
                    else if (op6 == 0x0F && sz == 3) mn = "frsqrts";
                } else {
                    if (op6 == 0x05 && sz == 3) mn = "fabd";
                    else if (op6 == 0x09 && sz == 1) mn = "fcmge";
                    else if (op6 == 0x09 && sz == 3) mn = "fcmgt";
                    else if (op6 == 0x0B && sz == 1) mn = "facge";
                    else if (op6 == 0x0B && sz == 3) mn = "facgt";
                    else if (op6 == 0x21 && (sz == 1 || sz == 2)) mn = "sqrdmlah";
                    else if (op6 == 0x23 && (sz == 1 || sz == 2)) mn = "sqrdmlsh";
                }
                if (mn) { fp = 1; dsz = (op6 == 0x21 || op6 == 0x23) ? (sz == 1 ? 1 : 2) : 1; }
            }
            if (!mn) {
                o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
            }
            {
                int s2sz = sesz >= 0 ? sesz : narrow ? sz + 1 : (fp && !lng ? dsz : sz);
                arm_sreg(d1, sizeof d1, dsz, rd);
                arm_sreg(d2, sizeof d2, s2sz, rn);
                arm_sreg(d3, sizeof d3, s2sz, Rm);
            }
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
            if (two) snprintf(o->operands, sizeof o->operands, "%s, %s", d1, d2);
            else if (fzero) snprintf(o->operands, sizeof o->operands, "%s, %s, #0.0", d1, d2);
            else if (zero) snprintf(o->operands, sizeof o->operands, "%s, %s, #0", d1, d2);
            else snprintf(o->operands, sizeof o->operands, "%s, %s, %s", d1, d2, d3);
            set_text(o); return 4;
        }
    }
    { /* SIMD table/duplicate/copy: top 0E/2E/4E/6E, bits24-21=0000 */
        uint32_t stop = (w >> 24) & 0xFFu;
        if (stop == 0x0Eu || stop == 0x2Eu || stop == 0x4Eu || stop == 0x6Eu) {
            int Q = (w >> 30) & 1, U = (w >> 29) & 1;
            int sz = (w >> 22) & 3, b21 = (w >> 21) & 1;
            int Rm = (w >> 16) & 31, op6 = (w >> 10) & 63;
            char v1[8], v2[8], v3[8], ar[8];
            arm_vreg(v1, sizeof v1, rd);
            arm_vreg(v2, sizeof v2, rn);
            arm_vreg(v3, sizeof v3, Rm);
            if (!b21 && !U && !((stop >> 4) & 1u)) { /* NEON LUTI2/LUTI4 + sz0 dot forms (bit21=0 space) */
                if (Q && sz >= 1 && (op6 & 3) == 0 && op6 < 0x20 && (sz == 3 || (op6 & 4) || (sz == 1 && (op6 & 8)))) {
                    if (sz == 3) {
                        snprintf(o->mnemonic, sizeof o->mnemonic, "luti2");
                        snprintf(o->operands, sizeof o->operands, "%s.8h, { %s.8h }, %s[%u]", v1, v2, v3, (unsigned)((op6 >> 2) & 7));
                    } else if (sz == 2) {
                        snprintf(o->mnemonic, sizeof o->mnemonic, "luti2");
                        snprintf(o->operands, sizeof o->operands, "%s.16b, { %s.16b }, %s[%u]", v1, v2, v3, (unsigned)((op6 >> 3) & 3));
                    } else if (op6 & 4) { /* luti4 .8h pair */
                        snprintf(o->mnemonic, sizeof o->mnemonic, "luti4");
                        snprintf(o->operands, sizeof o->operands, "%s.8h, { %s.8h, v%u.8h }, %s[%u]", v1, v2, (unsigned)((rn + 1) & 31), v3, (unsigned)((op6 >> 3) & 3));
                    } else { /* luti4 .16b single */
                        snprintf(o->mnemonic, sizeof o->mnemonic, "luti4");
                        snprintf(o->operands, sizeof o->operands, "%s.16b, { %s.16b }, %s[%u]", v1, v2, v3, (unsigned)((op6 >> 4) & 1));
                    }
                    set_text(o); return 4;
                }
                if (sz == 0 && op6 == 0x3D) { /* FP8 fcvtn 3-reg */
                    if (Q) { snprintf(o->mnemonic, sizeof o->mnemonic, "fcvtn2.16b"); snprintf(o->operands, sizeof o->operands, "%s, %s, %s", v1, v2, v3); }
                    else { snprintf(o->mnemonic, sizeof o->mnemonic, "fcvtn"); snprintf(o->operands, sizeof o->operands, "%s.8b, %s.4s, %s.4s", v1, v2, v3); }
                    set_text(o); return 4;
                }
                if (sz == 0 && (op6 == 0x3F || op6 == 0x31)) {
                    const char *dmn = op6 == 0x3F ? "fdot" : (Q ? "fmlalltb" : "fmlallbb");
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", dmn, op6 == 0x31 ? "4s" : (Q ? "4s" : "2s"));
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s", v1, v2, v3);
                    set_text(o); return 4;
                }
            }
            if (!b21 && sz == 0 && !U) {
                int len, i;
                if ((op6 & 3) == 0 && (op6 == 0x00 || op6 == 0x08 || op6 == 0x10 || op6 == 0x18 ||
                        op6 == 0x04 || op6 == 0x0C || op6 == 0x14 || op6 == 0x1C)) {
                    /* tbl/tbx: len=op6>>3 (1-4 regs), tbx=(op6>>2)&1 */
                    char tab[40];
                    len = (op6 >> 3) + 1;
                    tab[0] = '\0';
                    for (i = 0; i < len; i++) {
                        char vr[8];
                        arm_vreg(vr, sizeof vr, rn + i);
                        snprintf(tab + strlen(tab), sizeof tab - strlen(tab), "%s%s", i ? ", " : "", vr);
                    }
                    arm_arr(ar, sizeof ar, Q, 0);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", (op6 >> 2) & 1 ? "tbx" : "tbl", ar);
                    snprintf(o->operands, sizeof o->operands, "%s, { %s }, %s", v1, tab, v3);
                    set_text(o); return 4;
                }
                if (op6 == 0x01 || op6 == 0x03) { /* dup element / dup GP */
                    int esz = arm_ctz5(Rm), idx;
                    char gp[8];
                    if (esz < 0 || esz > 3 || (esz == 3 && !Q)) {
                        o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                    }
                    arm_arr(ar, sizeof ar, Q, esz);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "dup.%s", ar);
                    if (op6 == 0x01) {
                        idx = Rm >> (esz + 1);
                        snprintf(o->operands, sizeof o->operands, "%s, %s[%d]", v1, v2, idx);
                    } else {
                        arm_reg(gp, sizeof gp, esz == 3 ? 1 : 0, rn, false);
                        snprintf(o->operands, sizeof o->operands, "%s, %s", v1, gp);
                    }
                    set_text(o); return 4;
                }
                if (op6 == 0x07) { /* ins GP element */
                    int esz = arm_ctz5(Rm), idx;
                    char gp[8], sc[8];
                    if (esz < 0 || esz > 3 || !Q) {
                        o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                    }
                    idx = Rm >> (esz + 1);
                    arm_reg(gp, sizeof gp, esz == 3 ? 1 : 0, rn, false);
                    arm_sreg(sc, sizeof sc, esz, 0);
                    sc[1] = '\0';
                    snprintf(o->mnemonic, sizeof o->mnemonic, "mov.%s", sc);
                    snprintf(o->operands, sizeof o->operands, "%s[%d], %s", v1, idx, gp);
                    set_text(o); return 4;
                }
                if (op6 == 0x0B) { /* smov: B/H/S only, Q->w/x */
                    int esz = arm_ctz5(Rm), idx;
                    char gp[8], sc[8];
                    if (esz < 0 || esz > 2 || (esz == 2 && !Q)) {
                        o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                    }
                    idx = Rm >> (esz + 1);
                    arm_reg(gp, sizeof gp, Q, rd, false);
                    arm_sreg(sc, sizeof sc, esz, 0);
                    sc[1] = '\0';
                    snprintf(o->mnemonic, sizeof o->mnemonic, "smov.%s", sc);
                    snprintf(o->operands, sizeof o->operands, "%s, %s[%d]", gp, v2, idx);
                    set_text(o); return 4;
                }
                if (op6 == 0x0F) { /* umov B/H (Q=0,w) / mov S (Q=0,w) / mov D (Q=1,x) */
                    int esz = arm_ctz5(Rm), idx;
                    char gp[8], sc[8];
                    const char *mn = NULL;
                    if (esz == 0 || esz == 1) { if (!Q) mn = "umov"; }
                    else if (esz == 2) { if (!Q) mn = "mov"; }
                    else if (esz == 3) { if (Q) mn = "mov"; }
                    if (!mn) {
                        o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                    }
                    idx = Rm >> (esz + 1);
                    arm_reg(gp, sizeof gp, esz == 3 ? 1 : 0, rd, false);
                    arm_sreg(sc, sizeof sc, esz, 0);
                    sc[1] = '\0';
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", mn, sc);
                    snprintf(o->operands, sizeof o->operands, "%s, %s[%d]", gp, v2, idx);
                    set_text(o); return 4;
                }
                if (!(op6 == 0x06 || op6 == 0x0A || op6 == 0x0E || op6 == 0x16 || op6 == 0x1A || op6 == 0x1E)) {
                    o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                }
            }
            if (!b21 && sz == 0 && U) {
                if ((op6 & 1) == 0) { /* ext */
                    int imm = op6 >> 1;
                    if (imm >= (Q ? 16 : 8)) {
                        o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                    }
                    arm_arr(ar, sizeof ar, Q, 0);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "ext.%s", ar);
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s, #0x%x", v1, v2, v3, imm);
                    set_text(o); return 4;
                }
                if (!Q) {
                    o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                }
                /* ins element: Rm=imm5 (size+dstidx), srcidx=(op6>>(esz+1))&mask */
                {
                    int esz = arm_ctz5(Rm), didx, sidx;
                    char sc[8];
                    if (esz < 0 || esz > 3 || (op6 >> (esz + 1)) >= (16 >> esz)) {
                        o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                    }
                    didx = Rm >> (esz + 1);
                    sidx = (op6 >> (esz + 1)) & ((16 >> esz) - 1);
                    arm_sreg(sc, sizeof sc, esz, 0);
                    sc[1] = '\0';
                    snprintf(o->mnemonic, sizeof o->mnemonic, "mov.%s", sc);
                    snprintf(o->operands, sizeof o->operands, "%s[%d], %s[%d]", v1, didx, v2, sidx);
                    set_text(o); return 4;
                }
            }
            if (!U && !b21 && (Q || sz < 3) && (op6 == 0x06 || op6 == 0x0A || op6 == 0x0E || op6 == 0x16 || op6 == 0x1A || op6 == 0x1E)) { /* permute */
                const char *pmn = op6 == 0x06 ? "uzp1" : op6 == 0x0A ? "trn1" : op6 == 0x0E ? "zip1" : op6 == 0x16 ? "uzp2" : op6 == 0x1A ? "trn2" : "zip2";
                arm_arr(ar, sizeof ar, Q, sz);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", pmn, ar);
                snprintf(o->operands, sizeof o->operands, "%s, %s, %s", v1, v2, v3);
                set_text(o); return 4;
            }
            if (!b21 && (sz == 1 || sz == 3)) { /* FP16 3-reg */
                const char *mn = NULL;
                int minform = (sz == 3);
                if (!U) {
                    if (op6 == 0x01) mn = minform ? "fminnm" : "fmaxnm";
                    else if (op6 == 0x03) mn = minform ? "fmls" : "fmla";
                    else if (op6 == 0x05) mn = minform ? "fsub" : "fadd";
                    else if (op6 == 0x07 && !minform) mn = "fmulx";
                    else if (op6 == 0x09 && !minform) mn = "fcmeq";
                    else if (op6 == 0x0D) mn = minform ? "fmin" : "fmax";
                    else if (op6 == 0x0F) mn = minform ? "frsqrts" : "frecps";
                    else if (op6 == 0x07 && minform) mn = "famax";
                    else if (op6 == 0x31 && !minform) mn = Q ? "fmlalltt" : "fmlallbt";
                    else if (op6 == 0x3D && !minform) mn = "fcvtn3";
                    else if (op6 == 0x3F && !minform) mn = "fdot";
                    else if (op6 == 0x3F && minform) mn = Q ? "fmlalt" : "fmlalb";
                } else {
                    if (op6 == 0x01) mn = minform ? "fminnmp" : "fmaxnmp";
                    else if (op6 == 0x05) mn = minform ? "fabd" : "faddp";
                    else if (op6 == 0x07 && !minform) mn = "fmul";
                    else if (op6 == 0x09) mn = minform ? "fcmgt" : "fcmge";
                    else if (op6 == 0x0B) mn = minform ? "facgt" : "facge";
                    else if (op6 == 0x0D) mn = minform ? "fminp" : "fmaxp";
                    else if (op6 == 0x0F && !minform) mn = "fdiv";
                    else if (op6 == 0x3F) mn = minform ? (Q ? "bfmlalt" : "bfmlalb") : "bfdot";
                    else if (op6 == 0x3B && !minform && Q) mn = "bfmmla";
                    else if (op6 == 0x07 && minform) mn = "famin";
                    else if (op6 == 0x0F && minform) mn = "fscale";
                    else if ((op6 == 0x39 || op6 == 0x3D) && (!minform || Q)) mn = "fcadd";
                    else if ((op6 == 0x31 || op6 == 0x33 || op6 == 0x35 || op6 == 0x37) && (!minform || Q)) mn = "fcmla";
                    else if (op6 == 0x21 && !minform) mn = "sqrdmlah";
                    else if (op6 == 0x23 && !minform) mn = "sqrdmlsh";
                }
                if (!mn) {
                    o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                }
                if (!strcmp(mn, "famin") || !strcmp(mn, "fscale")) {
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", mn, Q ? "8h" : "4h");
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s", v1, v2, v3);
                    set_text(o); return 4;
                }
                if (!strcmp(mn, "fcadd") || !strcmp(mn, "fcmla")) {
                    int rot = !strcmp(mn, "fcadd") ? (op6 == 0x39 ? 90 : 270) : ((op6 >> 1) & 3) * 90;
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", mn, minform ? "2d" : (Q ? "8h" : "4h"));
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s, #%d", v1, v2, v3, rot);
                    set_text(o); return 4;
                }
                if (!strcmp(mn, "fcvtn3")) { /* FP8 fcvtn 3-reg, sized operands */
                    snprintf(o->mnemonic, sizeof o->mnemonic, "fcvtn");
                    snprintf(o->operands, sizeof o->operands, "%s.%s, %s.%s, %s.%s", v1, Q ? "16b" : "8b", v2, Q ? "8h" : "4h", v3, Q ? "8h" : "4h");
                    set_text(o); return 4;
                }
                if (op6 == 0x3F && minform && !U)
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s.8h", mn);
                else if (op6 == 0x31 && !U)
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s.4s", mn);
                else if ((op6 == 0x3F || op6 == 0x3B) && U)
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", mn, (op6 == 0x3F && !minform && !Q) ? "2s" : "4s");
                else
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", mn, Q ? "8h" : "4h");
                snprintf(o->operands, sizeof o->operands, "%s, %s, %s", v1, v2, v3);
                set_text(o); return 4;
            }
            {
                int s_merge = (!b21 && sz == 2);
                const char *mn = NULL;
                int is_fp = 0, is_long = 0;
                if (!U && !b21 && (Q || sz < 3) && (op6 == 0x06 || op6 == 0x0A || op6 == 0x0E || op6 == 0x16 || op6 == 0x1A || op6 == 0x1E)) { /* permute */
                    const char *pmn = op6 == 0x06 ? "uzp1" : op6 == 0x0A ? "trn1" : op6 == 0x0E ? "zip1" : op6 == 0x16 ? "uzp2" : op6 == 0x1A ? "trn2" : "zip2";
                    arm_arr(ar, sizeof ar, Q, sz);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", pmn, ar);
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s", v1, v2, v3);
                    set_text(o); return 4;
                }
                if (!b21 && !s_merge) {
                    o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                }
                if (!s_merge && op6 == 0x07) { /* bitwise: (U,sz)->op; orr+Rm==Rn->mov */
                    static const char *const B[2][4] = {
                        { "and", "bic", "orr", "orn" }, { "eor", "bsl", "bit", "bif" }
                    };
                    mn = B[U][sz];
                    arm_arr(ar, sizeof ar, Q, 0);
                    if (!U && sz == 2 && Rm == rn) {
                        snprintf(o->mnemonic, sizeof o->mnemonic, "mov.%s", ar);
                        snprintf(o->operands, sizeof o->operands, "%s, %s", v1, v2);
                    } else {
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", mn, ar);
                        snprintf(o->operands, sizeof o->operands, "%s, %s, %s", v1, v2, v3);
                    }
                    set_text(o); return 4;
                }
                if (!s_merge && U == 1 && op6 == 0x0E && Rm == 1) { /* shll/shll2 */
                    static const char *const S[3] = { "8h", "4s", "2d" };
                    if (sz > 2) {
                        o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                    }
                    snprintf(o->mnemonic, sizeof o->mnemonic, "shll%s.%s", Q ? "2" : "", S[sz]);
                    snprintf(o->operands, sizeof o->operands, "%s, %s, #%d", v1, v2, 8 << sz);
                    set_text(o); return 4;
                }
                if (!s_merge && (Rm == 16 || Rm == 17)) {
                    /* across lanes (else falls through to 3-reg with Rm as register) */
                    char sc[8];
                    int done = 1;
                    if (op6 == 0x0E && Rm == 16 && sz < 3 && (sz < 2 || Q)) { /* saddlv/uaddlv */
                        static const char *const S[3][2] = { { "8b", "16b" }, { "4h", "8h" }, { "2s", "4s" } };
                        mn = U ? "uaddlv" : "saddlv";
                        arm_sreg(sc, sizeof sc, sz + 1, rd);
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", mn, S[sz][Q]);
                        snprintf(o->operands, sizeof o->operands, "%s, %s", sc, v2);
                    } else if (op6 == 0x2E && Rm == 17 && sz < 3 && (sz < 2 || Q)) { /* addv (U=0 only) */
                        if (U) done = 0;
                        else {
                            mn = "addv";
                            arm_arr(ar, sizeof ar, Q, sz);
                            arm_sreg(sc, sizeof sc, sz, rd);
                            snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", mn, ar);
                            snprintf(o->operands, sizeof o->operands, "%s, %s", sc, v2);
                        }
                    } else if (op6 == 0x2A && sz < 3 && (sz < 2 || Q)) { /* max/min across */
                        if (Rm == 16) mn = U ? "umaxv" : "smaxv";
                        else mn = U ? "uminv" : "sminv";
                        arm_arr(ar, sizeof ar, Q, sz);
                        arm_sreg(sc, sizeof sc, sz, rd);
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", mn, ar);
                        snprintf(o->operands, sizeof o->operands, "%s, %s", sc, v2);
                    } else if (Rm == 16 && (op6 == 0x32 || op6 == 0x3E) && (sz == 0 || sz == 2)) {
                        /* FP across: U->H/S, sz->max/min, op6->v/nmv */
                        int ismin = (sz == 2), isnm = (op6 == 0x32);
                        if (!U) {
                            mn = ismin ? (isnm ? "fminnmv" : "fminv") : (isnm ? "fmaxnmv" : "fmaxv");
                            arm_sreg(sc, sizeof sc, 1, rd);
                            snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", mn, Q ? "8h" : "4h");
                            snprintf(o->operands, sizeof o->operands, "%s, %s", sc, v2);
                        } else if (Q) {
                            mn = ismin ? (isnm ? "fminnmv" : "fminv") : (isnm ? "fmaxnmv" : "fmaxv");
                            arm_sreg(sc, sizeof sc, 2, rd);
                            snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", mn, "4s");
                            snprintf(o->operands, sizeof o->operands, "%s, %s", sc, v2);
                        } else done = 0; /* U=1 FP across forms require Q=1 */
                    } else done = 0;
                    if (done) {
                        if (!mn) {
                            o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                        }
                        set_text(o); return 4;
                    }
                }
                if (!s_merge && Rm == 24 && sz == 3 && op6 == 0x3E && !U) { /* FP16 fabs */
                    snprintf(o->mnemonic, sizeof o->mnemonic, "fabs.%s", Q ? "8h" : "4h");
                    snprintf(o->operands, sizeof o->operands, "%s, %s", v1, v2);
                    set_text(o); return 4;
                }
                if (!s_merge && Rm == 24 && sz == 3 && op6 == 0x3E && U) { /* FP16 fneg */
                    snprintf(o->mnemonic, sizeof o->mnemonic, "fneg.%s", Q ? "8h" : "4h");
                    snprintf(o->operands, sizeof o->operands, "%s, %s", v1, v2);
                    set_text(o); return 4;
                }
                if (!s_merge && Rm == 24 && sz == 3 && (op6 == 0x32 || op6 == 0x36 || op6 == 0x3A)) {
                    /* FP-H compare against #0.0 */
                    if (!U && op6 == 0x32) mn = "fcmgt";
                    else if (U && op6 == 0x32) mn = "fcmge";
                    else if (!U && op6 == 0x3A) mn = "fcmlt";
                    else if (U && op6 == 0x36) mn = "fcmle";
                    else if (!U && op6 == 0x36) mn = "fcmeq";
                    if (!mn) {
                        o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                    }
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", mn, Q ? "8h" : "4h");
                    snprintf(o->operands, sizeof o->operands, "%s, %s, #0.0", v1, v2);
                    set_text(o); return 4;
                }
                if (!s_merge && Rm == 0 && (op6 == 0x22 || op6 == 0x26 || op6 == 0x2A || op6 == 0x32 || op6 == 0x36 || op6 == 0x3A)) {
                    /* compare against #0 / #0.0 (b21=1 only) */
                    if (op6 == 0x22 || op6 == 0x26 || op6 == 0x2A) {
                        if (!U) mn = op6 == 0x22 ? "cmgt" : op6 == 0x26 ? "cmeq" : "cmlt";
                        else mn = op6 == 0x22 ? "cmge" : op6 == 0x26 ? "cmle" : NULL;
                        if (!mn || (sz == 3 && !Q)) {
                            o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                        }
                        arm_arr(ar, sizeof ar, Q, sz);
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", mn, ar);
                        snprintf(o->operands, sizeof o->operands, "%s, %s, #0", v1, v2);
                        set_text(o); return 4;
                    }
                    if (sz == 2) arm_fparr(ar, sizeof ar, Q, 2);
                    else if (sz == 3 && Q == 1) snprintf(ar, sizeof ar, "2d");
                    else {
                        o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                    }
                    if (!U && op6 == 0x32) mn = "fcmgt";
                    else if (U && op6 == 0x32) mn = "fcmge";
                    else if (!U && op6 == 0x36) mn = "fcmeq";
                    else if (!U && op6 == 0x3A) mn = "fcmlt";
                    else if (U && op6 == 0x36) mn = "fcmle";
                    if (!mn) {
                        o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                    }
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", mn, ar);
                    snprintf(o->operands, sizeof o->operands, "%s, %s, #0.0", v1, v2);
                    set_text(o); return 4;
                }
                if (!s_merge && (Rm == 0 || Rm == 1 || Rm == 8 || Rm == 25)) {
                    /* 2-register misc (else falls through to 3-reg with Rm as register) */
                    int ok = 1;
                    mn = NULL; is_fp = 0; is_long = 0;
                    if (Rm == 0) {
                        if (op6 == 0x02 && !U && sz < 3) { mn = "rev64"; }
                        else if (op6 == 0x02 && U && sz < 2) { mn = "rev32"; }
                        else if (op6 == 0x06 && !U && sz == 0) { mn = "rev16"; }
                        else if (op6 == 0x0A) mn = U ? "uaddlp" : "saddlp", is_long = 1;
                        else if (op6 == 0x0E && (sz < 3 || Q)) mn = U ? "usqadd" : "suqadd";
                        else if (op6 == 0x12 && sz < 3) mn = U ? "clz" : "cls";
                        else if (op6 == 0x16 && !U && sz == 0) mn = "cnt";
                        else if (op6 == 0x16 && U && sz == 0) mn = "mvn";
                        else if (op6 == 0x16 && U && sz == 1) { mn = "rbit"; }
                        else if (op6 == 0x1A) mn = U ? "uadalp" : "sadalp", is_long = 1;
                        else if (op6 == 0x1E && (sz < 3 || Q)) mn = U ? "sqneg" : "sqabs";
                        else if (op6 == 0x2E && (sz < 3 || Q)) mn = U ? "neg" : "abs";
                        else if (op6 == 0x3E && (sz == 2 || (sz == 3 && Q))) mn = U ? "fneg" : "fabs";
                        else ok = 0;
                        if (mn && op6 == 0x16 && U && sz == 1) {
                            snprintf(ar, sizeof ar, "%s", Q ? "16b" : "8b");
                        } else if (mn && (op6 == 0x02 || op6 == 0x06)) {
                            arm_arr(ar, sizeof ar, Q, sz);
                        } else if (mn && is_long) {
                            if (sz > 2) ok = 0;
                            else {
                                static const char *const S[3][2] = { { "4h", "8h" }, { "2s", "4s" }, { "1d", "2d" } };
                                snprintf(ar, sizeof ar, "%s", S[sz][Q]);
                            }
                        } else if (mn) arm_arr(ar, sizeof ar, Q, sz);
                    } else if (Rm == 1) {
                        if (op6 == 0x0A && !U) { mn = "xtn"; is_long = 2; }
                        else if (op6 == 0x0A && U) { mn = "sqxtun"; is_long = 2; }
                        else if (op6 == 0x12) { mn = U ? "uqxtn" : "sqxtn"; is_long = 2; }
                        else if (op6 == 0x1A && !U) mn = "fcvtn", is_long = 3;
                        else if (op6 == 0x1A && U) mn = "fcvtxn", is_long = 4;
                        else if (op6 == 0x1E && !U) mn = "fcvtl", is_long = 5;
                        else if (op6 == 0x1E && U) { mn = "f1cvtl"; is_long = 6; }
                        else if (op6 == 0x22 && !U && sz == 0) mn = "frintn", is_fp = 1;
                        else if (op6 == 0x22 && !U && sz == 2) mn = "frintp", is_fp = 1;
                        else if (op6 == 0x22 && !U && sz == 1 && Q) mn = "frintn", is_fp = 1;
                        else if (op6 == 0x22 && !U && sz == 3 && Q) mn = "frintp", is_fp = 1;
                        else if (op6 == 0x22 && U && sz == 0) mn = "frinta", is_fp = 1;
                        else if (op6 == 0x22 && U && sz == 1 && Q) mn = "frinta", is_fp = 1;
                        else if (op6 == 0x26 && !U && sz == 0) mn = "frintm", is_fp = 1;
                        else if (op6 == 0x26 && !U && sz == 2) mn = "frintz", is_fp = 1;
                        else if (op6 == 0x26 && !U && sz == 1 && Q) mn = "frintm", is_fp = 1;
                        else if (op6 == 0x26 && !U && sz == 3 && Q) mn = "frintz", is_fp = 1;
                        else if (op6 == 0x26 && U && sz == 0) mn = "frintx", is_fp = 1;
                        else if (op6 == 0x26 && U && sz == 2) mn = "frinti", is_fp = 1;
                        else if (op6 == 0x26 && U && sz == 1 && Q) mn = "frintx", is_fp = 1;
                        else if (op6 == 0x26 && U && sz == 3 && Q) mn = "frinti", is_fp = 1;
                        else if (op6 == 0x2A && sz == 0) mn = !U ? "fcvtns" : "fcvtnu", is_fp = 1;
                        else if (op6 == 0x2A && sz == 2) mn = !U ? "fcvtps" : "fcvtpu", is_fp = 1;
                        else if (op6 == 0x2A && sz == 1 && Q) mn = !U ? "fcvtns" : "fcvtnu", is_fp = 1;
                        else if (op6 == 0x2A && sz == 3 && Q) mn = !U ? "fcvtps" : "fcvtpu", is_fp = 2;
                        else if (op6 == 0x2E && sz == 0) mn = !U ? "fcvtms" : "fcvtmu", is_fp = 1;
                        else if (op6 == 0x2E && sz == 2) mn = !U ? "fcvtzs" : "fcvtzu", is_fp = 1;
                        else if (op6 == 0x2E && sz == 1 && Q) mn = !U ? "fcvtms" : "fcvtmu", is_fp = 1;
                        else if (op6 == 0x2E && sz == 3 && Q) mn = !U ? "fcvtzs" : "fcvtzu", is_fp = 2;
                        else if (op6 == 0x32 && !U && sz == 0) mn = "fcvtas", is_fp = 1;
                        else if (op6 == 0x32 && U && sz == 0) mn = "fcvtau", is_fp = 1;
                        else if (op6 == 0x32 && !U && sz == 2) mn = "urecpe", is_fp = 1;
                        else if (op6 == 0x32 && U && sz == 2) mn = "ursqrte", is_fp = 1;
                        else if (op6 == 0x32 && sz == 1 && Q) mn = !U ? "fcvtas" : "fcvtau", is_fp = 1;
                        else if (op6 == 0x36 && (sz == 0 || (sz == 1 && Q))) mn = !U ? "scvtf" : "ucvtf", is_fp = 1;
                        else if (op6 == 0x36 && !U && sz == 2) mn = "frecpe", is_fp = 1;
                        else if (op6 == 0x36 && !U && sz == 3 && Q) mn = "frecpe", is_fp = 1;
                        else if (op6 == 0x36 && U && sz == 3 && Q) mn = "frsqrte", is_fp = 1;
                        else if (op6 == 0x36 && U && sz == 2) mn = "frsqrte", is_fp = 1;
                        else if (op6 == 0x3A && (sz == 0 || (sz == 1 && Q))) mn = !U ? "frint32z" : "frint32x", is_fp = 1;
                        else if (op6 == 0x3E && sz == 0) mn = !U ? "frint64z" : "frint64x", is_fp = 1;
                        else if (op6 == 0x3E && sz == 1 && Q) mn = !U ? "frint64z" : "frint64x", is_fp = 1;
                        else if (op6 == 0x3E && sz == 2 && U) mn = "fsqrt", is_fp = 1;
                        else if (op6 == 0x3E && sz == 3 && Q && U) mn = "fsqrt", is_fp = 1;
                        else ok = 0;
                        if (mn && is_long == 2) { /* narrowing xtn */
                            if (sz > 2) ok = 0;
                            else {
                                arm_arr(ar, sizeof ar, Q, sz);
                                if (Q) {
                                    char m2[16];
                                    snprintf(m2, sizeof m2, "%s2", mn);
                                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", m2, ar);
                                    snprintf(o->operands, sizeof o->operands, "%s, %s", v1, v2);
                                    set_text(o); return 4;
                                }
                            }
                        } else if (mn && is_long == 3) { /* fcvtn/bfcvtn (sized operands) */
                            char d[8], s[8];
                            if (sz == 2) { /* bfcvtn: arrangement in mnemonic, bare operands */
                                snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", Q ? "bfcvtn2" : "bfcvtn", Q ? "8h" : "4h");
                                snprintf(o->operands, sizeof o->operands, "%s, %s", v1, v2);
                                set_text(o); return 4;
                            }
                            if (sz == 0) { snprintf(d, sizeof d, "%s", Q ? "8h" : "4h"); snprintf(s, sizeof s, "4s"); }
                            else if (sz == 1) { snprintf(d, sizeof d, "%s", Q ? "4s" : "2s"); snprintf(s, sizeof s, "2d"); }
                            else ok = 0;
                            if (ok) {
                                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", Q ? "fcvtn2" : "fcvtn");
                                snprintf(o->operands, sizeof o->operands, "%s.%s, %s.%s", v1, d, v2, s);
                                set_text(o); return 4;
                            }
                        } else if (mn && is_long == 4) { /* fcvtxn: bare mnemonic, sized operands */
                            if (sz != 1) ok = 0;
                            else {
                                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", Q ? "fcvtxn2" : "fcvtxn");
                                snprintf(o->operands, sizeof o->operands, "%s.%s, %s.2d", v1, Q ? "4s" : "2s", v2);
                                set_text(o); return 4;
                            }
                        } else if (mn && is_long == 6) { /* f1cvtl family */
                            static const char *const F[4] = { "f1cvtl", "f2cvtl", "bf1cvtl", "bf2cvtl" };
                            snprintf(o->mnemonic, sizeof o->mnemonic, "%s%s.8h", F[sz], Q ? "2" : "");
                            snprintf(o->operands, sizeof o->operands, "%s, %s", v1, v2);
                            set_text(o); return 4;
                        } else if (mn && is_long == 5) { /* fcvtl (sized operands) */
                            char d[8], s[8];
                            if (sz == 0) { snprintf(d, sizeof d, "4s"); snprintf(s, sizeof s, "%s", Q ? "8h" : "4h"); }
                            else if (sz == 1) { snprintf(d, sizeof d, "2d"); snprintf(s, sizeof s, "%s", Q ? "4s" : "2s"); }
                            else ok = 0;
                            if (ok) {
                                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", Q ? "fcvtl2" : "fcvtl");
                                snprintf(o->operands, sizeof o->operands, "%s.%s, %s.%s", v1, d, v2, s);
                                set_text(o); return 4;
                            }
                        } else if (mn && is_fp) {
                            if (op6 == 0x3A) snprintf(ar, sizeof ar, "%s", sz == 0 ? (Q ? "4s" : "2s") : "2d"); /* frint32z/x: elem=sz+1 */
                            else if ((op6 == 0x36 || op6 == 0x3E) && sz == 2) snprintf(ar, sizeof ar, "%s", Q ? "4s" : "2s"); /* frsqrte/fsqrt sz2 */
                            else if (sz == 0 && Q) snprintf(ar, sizeof ar, "4s"); /* Rm=1 FP forms: (Q1,sz0) is .4s */
                            else arm_fparr(ar, sizeof ar, Q, sz);
                            if (!ar[0]) ok = 0;
                        } else if (mn) arm_arr(ar, sizeof ar, Q, sz);
                    } else if (Rm == 8) {
                        if (!U && sz == 0 && Q && op6 == 0x12) mn = "aese";
                        else if (!U && sz == 0 && Q && op6 == 0x16) mn = "aesd";
                        else if (!U && sz == 0 && Q && op6 == 0x1A) mn = "aesmc";
                        else if (!U && sz == 0 && Q && op6 == 0x1E) mn = "aesimc";
                        else ok = 0;
                        if (mn) snprintf(ar, sizeof ar, "%s", Q ? "16b" : "8b");
                    } else { /* Rm == 25: H-variants */
                        if (!U && sz == 1 && op6 == 0x22) mn = "frintn";
                        else if (U && sz == 1 && op6 == 0x22) mn = "frinta";
                        else if (!U && sz == 1 && op6 == 0x26) mn = "frintm";
                        else if (!U && sz == 1 && op6 == 0x2A) mn = "fcvtns";
                        else if (!U && sz == 1 && op6 == 0x2E) mn = "fcvtms";
                        else if (!U && sz == 1 && op6 == 0x32) mn = "fcvtas";
                        else if (!U && sz == 3 && op6 == 0x22) mn = "frintp";
                        else if (!U && sz == 3 && op6 == 0x26) mn = "frintz";
                        else if (U && sz == 1 && op6 == 0x26) mn = "frintx";
                        else if (!U && sz == 3 && op6 == 0x36) mn = "frecpe";
                        else if (U && sz == 3 && op6 == 0x36) mn = "frsqrte";
                        else if (U && sz == 3 && op6 == 0x26) mn = "frinti";
                        else if (U && sz == 3 && op6 == 0x3E) mn = "fsqrt";
                        else if (!U && sz == 3 && op6 == 0x2E) mn = "fcvtzs";
                        else if (U && sz == 3 && op6 == 0x2E) mn = "fcvtzu";
                        else if (!U && sz == 3 && op6 == 0x2A) mn = "fcvtps";
                        else if (U && sz == 3 && op6 == 0x2A) mn = "fcvtpu";
                        else if (U && sz == 1 && op6 == 0x2A) mn = "fcvtnu";
                        else if (U && sz == 1 && op6 == 0x2E) mn = "fcvtmu";
                        else if (U && sz == 1 && op6 == 0x32) mn = "fcvtau";
                        else if (sz == 1 && op6 == 0x36) mn = U ? "ucvtf" : "scvtf";
                        else ok = 0;
                        if (mn) snprintf(ar, sizeof ar, "%s", Q ? "8h" : "4h");
                    }
                    if (ok && mn) {
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", mn, ar);
                        snprintf(o->operands, sizeof o->operands, "%s, %s", v1, v2);
                        set_text(o); return 4;
                    }
                    /* else fall through to 3-reg with Rm as register */
                }
                /* b21=0,sz=2 (s_merge): DOT/MMLA/TRN only; all other op6 UNALLOCATED */
                if (s_merge) {
                    if (!U && (op6 == 0x25 || op6 == 0x27)) { /* sdot/usdot vector */
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", op6 == 0x25 ? "sdot" : "usdot", Q ? "4s" : "2s");
                        snprintf(o->operands, sizeof o->operands, "%s, %s, %s", v1, v2, v3);
                        set_text(o); return 4;
                    }
                    if (!U && (op6 == 0x0A || op6 == 0x1A)) {
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s.4s", op6 == 0x0A ? "trn1" : "trn2");
                        snprintf(o->operands, sizeof o->operands, "%s, %s, %s", v1, v2, v3);
                        set_text(o); return 4;
                    }
                    if (U && op6 == 0x25) { /* udot vector */
                        snprintf(o->mnemonic, sizeof o->mnemonic, "udot.%s", Q ? "4s" : "2s");
                        snprintf(o->operands, sizeof o->operands, "%s, %s, %s", v1, v2, v3);
                        set_text(o); return 4;
                    }
                    if (U && (op6 == 0x21 || op6 == 0x23)) { /* sqrdmlah/sqrdmlsh */
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", op6 == 0x21 ? "sqrdmlah" : "sqrdmlsh", Q ? "4s" : "2s");
                        snprintf(o->operands, sizeof o->operands, "%s, %s, %s", v1, v2, v3);
                        set_text(o); return 4;
                    }
                    if (U && (op6 == 0x39 || op6 == 0x3D)) { /* fcadd */
                        snprintf(o->mnemonic, sizeof o->mnemonic, "fcadd.%s", Q ? "4s" : "2s");
                        snprintf(o->operands, sizeof o->operands, "%s, %s, %s, #%d", v1, v2, v3, op6 == 0x39 ? 90 : 270);
                        set_text(o); return 4;
                    }
                    if (U && (op6 == 0x31 || op6 == 0x33 || op6 == 0x35 || op6 == 0x37)) { /* fcmla */
                        snprintf(o->mnemonic, sizeof o->mnemonic, "fcmla.%s", Q ? "4s" : "2s");
                        snprintf(o->operands, sizeof o->operands, "%s, %s, %s, #%d", v1, v2, v3, ((op6 >> 1) & 3) * 90);
                        set_text(o); return 4;
                    }
                    o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                }
                /* 3-register same/long/narrow (Rm is a register) */
                {
                    mn = NULL; is_fp = 0; is_long = 0;
                    if (!U) {
                        if (op6 == 0x00 && sz < 3) { mn = "saddl"; is_long = 1; }
                        else if (op6 == 0x01 && sz < 3) mn = "shadd";
                        else if (op6 == 0x03) mn = "sqadd";
                        else if (op6 == 0x05 && sz < 3) mn = "srhadd";
                        else if (op6 == 0x04 && sz < 3) { mn = "saddw"; is_long = 1; }
                        else if (op6 == 0x08 && sz < 3) { mn = "ssubl"; is_long = 1; }
                        else if (op6 == 0x09 && sz < 3) mn = "shsub";
                        else if (op6 == 0x0B) mn = "sqsub";
                        else if (op6 == 0x0C && sz < 3) { mn = "ssubw"; is_long = 1; }
                        else if (op6 == 0x0D) mn = "cmgt";
                        else if (op6 == 0x0F) mn = "cmge";
                        else if (op6 == 0x10 && sz < 3) { mn = "addhn"; is_long = 2; }
                        else if (op6 == 0x11 && (sz < 3 || Q)) mn = "sshl";
                        else if (op6 == 0x13 && (sz < 3 || Q)) mn = "sqshl";
                        else if (op6 == 0x14 && sz < 3) { mn = "sabal"; is_long = 1; }
                        else if (op6 == 0x15 && (sz < 3 || Q)) mn = "srshl";
                        else if (op6 == 0x17 && (sz < 3 || Q)) mn = "sqrshl";
                        else if (op6 == 0x18 && sz < 3) { mn = "subhn"; is_long = 2; }
                        else if (op6 == 0x19 && sz < 3) mn = "smax";
                        else if (op6 == 0x1B && sz < 3) mn = "smin";
                        else if (op6 == 0x1C && sz < 3) { mn = "sabdl"; is_long = 1; }
                        else if (op6 == 0x1D && sz < 3) mn = "sabd";
                        else if (op6 == 0x1F && sz < 3) mn = "saba";
                        else if (op6 == 0x20 && sz < 3) { mn = "smlal"; is_long = 1; }
                        else if (op6 == 0x24 && sz >= 1 && sz <= 2) { mn = "sqdmlal"; is_long = 1; }
                        else if (op6 == 0x21) mn = "add";
                        else if (op6 == 0x23) mn = "cmtst";
                        else if (op6 == 0x25 && sz < 3) mn = "mla";
                        else if (op6 == 0x27 && sz < 3) mn = "mul";
                        else if (op6 == 0x28 && sz < 3) { mn = "smlsl"; is_long = 1; }
                        else if (op6 == 0x29 && sz < 3) mn = "smaxp";
                        else if (op6 == 0x2B && sz < 3) mn = "sminp";
                        else if (op6 == 0x2C && sz >= 1 && sz <= 2) { mn = "sqdmlsl"; is_long = 1; }
                        else if (op6 == 0x2D && (sz == 1 || sz == 2)) mn = "sqdmulh";
                        else if (op6 == 0x2F && (sz < 3 || Q)) mn = "addp";
                        else if (op6 == 0x30 && sz < 3) { mn = "smull"; is_long = 1; }
                        else if (op6 == 0x34 && sz >= 1 && sz <= 2) { mn = "sqdmull"; is_long = 1; }
                        else if (op6 == 0x31) mn = (sz & 2) ? "fminnm" : "fmaxnm", is_fp = 1;
                        else if (op6 == 0x33) mn = (sz & 2) ? "fmls" : "fmla", is_fp = 1;
                        else if (op6 == 0x35) mn = (sz & 2) ? "fsub" : "fadd", is_fp = 1;
                        else if (op6 == 0x37 && sz < 2) mn = "fmulx", is_fp = 1;
                        else if (op6 == 0x37 && sz == 2) mn = "famax", is_fp = 1;
                        else if (op6 == 0x37 && sz == 3 && Q) mn = "famax", is_fp = 1;
                        else if (op6 == 0x38 && sz == 0) { mn = "pmull"; is_long = 3; }
                        else if (op6 == 0x38 && sz == 3) { mn = "pmull"; is_long = 4; }
                        else if (op6 == 0x39 && sz < 2) mn = "fcmeq", is_fp = 1;
                        else if (op6 == 0x3B && sz == 0) mn = "fmlal", is_fp = 1;
                        else if (op6 == 0x3B && sz == 2) mn = "fmlsl", is_fp = 1;
                        else if (op6 == 0x3D) mn = (sz & 2) ? "fmin" : "fmax", is_fp = 1;
                        else if (op6 == 0x3F) mn = (sz & 2) ? "frsqrts" : "frecps", is_fp = 1;
                    } else {
                        if (op6 == 0x00 && sz < 3) { mn = "uaddl"; is_long = 1; }
                        else if (op6 == 0x01 && sz < 3) mn = "uhadd";
                        else if (op6 == 0x03) mn = "uqadd";
                        else if (op6 == 0x05 && sz < 3) mn = "urhadd";
                        else if (op6 == 0x04 && sz < 3) { mn = "uaddw"; is_long = 1; }
                        else if (op6 == 0x08 && sz < 3) { mn = "usubl"; is_long = 1; }
                        else if (op6 == 0x0C && sz < 3) { mn = "usubw"; is_long = 1; }
                        else if (op6 == 0x09 && sz < 3) mn = "uhsub";
                        else if (op6 == 0x0B) mn = "uqsub";
                        else if (op6 == 0x0D) mn = "cmhi";
                        else if (op6 == 0x0F) mn = "cmhs";
                        else if (op6 == 0x10 && sz < 3) { mn = "raddhn"; is_long = 2; }
                        else if (op6 == 0x11 && (sz < 3 || Q)) mn = "ushl";
                        else if (op6 == 0x13 && (sz < 3 || Q)) mn = "uqshl";
                        else if (op6 == 0x14 && sz < 3) { mn = "uabal"; is_long = 1; }
                        else if (op6 == 0x15 && (sz < 3 || Q)) mn = "urshl";
                        else if (op6 == 0x17 && (sz < 3 || Q)) mn = "uqrshl";
                        else if (op6 == 0x18 && sz < 3) { mn = "rsubhn"; is_long = 2; }
                        else if (op6 == 0x19 && sz < 3) mn = "umax";
                        else if (op6 == 0x1B && sz < 3) mn = "umin";
                        else if (op6 == 0x1C && sz < 3) { mn = "uabdl"; is_long = 1; }
                        else if (op6 == 0x1D && sz < 3) mn = "uabd";
                        else if (op6 == 0x1F && sz < 3) mn = "uaba";
                        else if (op6 == 0x20 && sz < 3) { mn = "umlal"; is_long = 1; }
                        else if (op6 == 0x21) mn = "sub";
                        else if (op6 == 0x23) mn = "cmeq";
                        else if (op6 == 0x25 && sz < 3) mn = "mls";
                        else if (op6 == 0x27 && sz == 0) mn = "pmul";
                        else if (op6 == 0x28 && sz < 3) { mn = "umlsl"; is_long = 1; }
                        else if (op6 == 0x29 && sz < 3) mn = "umaxp";
                        else if (op6 == 0x2B && sz < 3) mn = "uminp";
                        else if (op6 == 0x2D && (sz == 1 || sz == 2)) mn = "sqrdmulh";
                        else if (op6 == 0x30 && sz < 3) { mn = "umull"; is_long = 1; }
                        else if (op6 == 0x31 && sz < 2) mn = "fmaxnmp", is_fp = 1;
                        else if (op6 == 0x31 && sz >= 2) mn = "fminnmp", is_fp = 1;
                        else if (op6 == 0x35 && sz < 2) mn = "faddp", is_fp = 1;
                        else if (op6 == 0x35 && sz >= 2) mn = "fabd", is_fp = 1;
                        else if (op6 == 0x37 && sz < 2) mn = "fmul", is_fp = 1;
                        else if (op6 == 0x37 && sz == 2) mn = "famin", is_fp = 1;
                        else if (op6 == 0x37 && sz == 3 && Q) mn = "famin", is_fp = 1;
                        else if (op6 == 0x33 && sz == 0) mn = "fmlal2", is_fp = 1;
                        else if (op6 == 0x33 && sz == 2) mn = "fmlsl2", is_fp = 1;
                        else if (op6 == 0x39 && sz < 2) mn = "fcmge", is_fp = 1;
                        else if (op6 == 0x39 && sz >= 2) mn = "fcmgt", is_fp = 1;
                        else if (op6 == 0x3B && sz < 2) mn = "facge", is_fp = 1;
                        else if (op6 == 0x3B && sz >= 2) mn = "facgt", is_fp = 1;
                        else if (op6 == 0x3D && sz < 2) mn = "fmaxp", is_fp = 1;
                        else if (op6 == 0x3D && sz >= 2) mn = "fminp", is_fp = 1;
                        else if (op6 == 0x3F && sz < 2) mn = "fdiv", is_fp = 1;
                        else if (op6 == 0x3F && sz == 2) mn = "fscale", is_fp = 1;
                        else if (op6 == 0x3F && sz == 3 && Q) mn = "fscale", is_fp = 1;
                    }
                    if (!mn) {
                        o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                    }
                    if (!strcmp(mn, "fcadd") || !strcmp(mn, "fcmla")) {
                        int rot = !strcmp(mn, "fcadd") ? (op6 == 0x39 ? 90 : 270) : ((op6 >> 1) & 3) * 90;
                        arm_fparr(ar, sizeof ar, Q, sz);
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", mn, ar);
                        snprintf(o->operands, sizeof o->operands, "%s, %s, %s, #%d", v1, v2, v3, rot);
                        set_text(o); return 4;
                    }
                    if (is_long == 1) {
                        static const char *const S[3] = { "8h", "4s", "2d" };
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s%s.%s", mn, Q ? "2" : "", S[sz]);
                    } else if (is_long == 2) {
                        arm_arr(ar, sizeof ar, Q, sz);
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s%s.%s", mn, Q ? "2" : "", ar);
                    } else if (is_long == 3) {
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s%s.%s", mn, Q ? "2" : "", "8h");
                    } else if (is_long == 4) {
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s%s.%s", mn, Q ? "2" : "", "1q");
                    } else if (is_long == 5) {
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", mn, Q ? "4s" : "2s");
                    } else if (is_fp) {
                        if (sz & 1) {
                            if (!Q) {
                                o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                            }
                            snprintf(ar, sizeof ar, "2d");
                        } else snprintf(ar, sizeof ar, "%s", Q ? "4s" : "2s");
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", mn, ar);
                    } else {
                        if (sz == 3 && !Q) {
                            o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
                        }
                        arm_arr(ar, sizeof ar, Q, sz);
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s.%s", mn, ar);
                    }
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s", v1, v2, v3);
                    set_text(o); return 4;
                }
            }
        }
    }
    if (((w >> 31) & 1u) == 0u && (((w >> 24) & 0x3Fu) == 0x0Cu || ((w >> 24) & 0x3Fu) == 0x0Du)) { /* SIMD ld/st structure */
        int single = (int)((w >> 24) & 1u);
        int Q = (w >> 30) & 1, L = (w >> 22) & 1, post = (w >> 23) & 1;
        int rm5 = (w >> 16) & 31, op4 = (w >> 12) & 15, size = (w >> 10) & 3;
        char rb[8], list[64], arr[8];
        int nregs = 0, num = 0, idx = -1, esz = size, immamt = 0;
        int i;
        if (!post && rm5 != 0 && !(single && rm5 == 1 && ((w >> 14) & 3) == 2 && ((w >> 10) & 1u) && !((w >> 11) & 3u) && !((w >> 21) & 1u) && !((w >> 13) & 1u))) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; } /* rm5==1 exemption: RCpc3 stl1/ldap1 */
        if (!single) {
            if ((w >> 21) & 1) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            switch (op4) {
            case 0x0: num = 4; nregs = 4; break;
            case 0x2: num = 1; nregs = 4; break;
            case 0x4: num = 3; nregs = 3; break;
            case 0x6: num = 1; nregs = 3; break;
            case 0x7: num = 1; nregs = 1; break;
            case 0x8: num = 2; nregs = 2; break;
            case 0xA: num = 1; nregs = 2; break;
            default: o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
            }
            if (num > 1 && size == 3 && !Q) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            arm_arr(arr, sizeof arr, Q, size);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s%d.%s", L ? "ld" : "st", num, arr);
            immamt = nregs * (Q ? 16 : 8);
        } else {
            int cls = (w >> 14) & 3;
            nregs = 1 + ((w >> 21) & 1) + 2 * ((w >> 13) & 1);
            if (cls == 3) { /* replicate: loads only, bit12 must be 0 */
                if (!L || ((w >> 12) & 1)) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                arm_arr(arr, sizeof arr, Q, size);
                snprintf(o->mnemonic, sizeof o->mnemonic, "ld%dr.%s", nregs, arr);
                immamt = nregs * (1 << size);
            } else { /* lane: idx low bits in 12-10, Q is the top idx bit */
                if (cls == 0) { esz = 0; idx = (Q << 3) | ((w >> 10) & 7); }
                else if (cls == 1) {
                    if ((w >> 10) & 1) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                    esz = 1; idx = (Q << 2) | ((w >> 11) & 3);
                } else if (!((w >> 10) & 1)) {
                    if ((w >> 11) & 1) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                    esz = 2; idx = (Q << 1) | ((w >> 12) & 1);
                } else {
                    if ((w >> 11) & 3) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                    esz = 3; idx = Q;
                }
                if (!post && esz == 3 && rm5 == 1 && nregs == 1) snprintf(o->mnemonic, sizeof o->mnemonic, "%s%d", L ? "ldap" : "stl", nregs); /* RCpc3 */
                else snprintf(o->mnemonic, sizeof o->mnemonic, "%s%d.%c", L ? "ld" : "st", nregs, "bhsd"[esz]);
                immamt = nregs * (1 << esz);
            }
        }
        {
            size_t lp = 0;
            lp += (size_t)snprintf(list + lp, sizeof list - lp, "{ ");
            for (i = 0; i < nregs; i++) {
                arm_vreg(rb, sizeof rb, rd + i);
                if (single && !post && esz == 3 && rm5 == 1 && nregs == 1 && idx >= 0) snprintf(rb + strlen(rb), sizeof rb - strlen(rb), ".d"); /* RCpc3 lane suffix in list */
                lp += (size_t)snprintf(list + lp, sizeof list - lp, "%s%s", i ? ", " : "", rb);
            }
            (void)snprintf(list + lp, sizeof list - lp, " }");
        }
        arm_reg(b2, sizeof b2, 1, rn, true);
        if (idx >= 0) snprintf(o->operands, sizeof o->operands, "%s[%d], [%s]", list, idx, b2);
        else snprintf(o->operands, sizeof o->operands, "%s, [%s]", list, b2);
        if (post) {
            size_t lp = strlen(o->operands);
            if (rm5 == 31) snprintf(o->operands + lp, sizeof o->operands - lp, ", #%d", immamt);
            else {
                arm_reg(rb, sizeof rb, 1, rm5, false);
                snprintf(o->operands + lp, sizeof o->operands - lp, ", %s", rb);
            }
        }
        set_text(o); return 4;
    }
    if (((w >> 24) & 0x3Fu) == 0x09u) { /* CAST/CASPT: bit23=1, bit21=0; size01=pair, size11=single */
        int size = (w >> 30) & 3;
        int b23 = (w >> 23) & 1, b22 = (w >> 22) & 1, b21 = (w >> 21) & 1, b15 = (w >> 15) & 1;
        int rs = (w >> 16) & 31;
        const char *ord = b22 ? (b15 ? "al" : "a") : (b15 ? "l" : "");
        char g1[8], g2[8], g3[8], g4[8];
        if ((size == 2 || size == 3) && !b23 && !b21) { /* sttxr/ldtxr family: bit22=L, bit15=A; size3 = X Rt */
            arm_reg(g1, sizeof g1, 0, rs, false);
            arm_reg(g2, sizeof g2, size == 3 ? 1 : 0, rd, false);
            arm_reg(b2, sizeof b2, 1, rn, true);
            if (b22) {
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", b15 ? "ldatxr" : "ldtxr");
                snprintf(o->operands, sizeof o->operands, "%s, [%s]", g2, b2);
            } else {
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", b15 ? "stltxr" : "sttxr");
                snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", g1, g2, b2);
            }
            set_text(o); return 4;
        }
        if (!b23 || b21 || (size != 1 && size != 3)) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        arm_reg(b2, sizeof b2, 1, rn, true);
        if (size == 1) { /* caspt pair: x regs, even */
            if ((rs & 1) || (rd & 1)) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            arm_reg(g1, sizeof g1, 1, rs, false);
            arm_reg(g2, sizeof g2, 1, rs + 1, false);
            arm_reg(g3, sizeof g3, 1, rd, false);
            arm_reg(g4, sizeof g4, 1, rd + 1, false);
            snprintf(o->mnemonic, sizeof o->mnemonic, "casp%st", ord);
            snprintf(o->operands, sizeof o->operands, "%s, %s, %s, %s, [%s]", g1, g2, g3, g4, b2);
        } else { /* cast single: x regs */
            arm_reg(g1, sizeof g1, 1, rs, false);
            arm_reg(g2, sizeof g2, 1, rd, false);
            snprintf(o->mnemonic, sizeof o->mnemonic, "cas%st", ord);
            snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", g1, g2, b2);
        }
        set_text(o); return 4;
    }
    if (((w >> 24) & 0x3Fu) == 0x08u) { /* CAS/CASP, LDAR/STLR, exclusives, STXP/LDXP */
        int b23 = (w >> 23) & 1, b22 = (w >> 22) & 1, b21 = (w >> 21) & 1;
        int rs = (w >> 16) & 31;
        int size = (w >> 30) & 3;
        const char *ssz = size == 0 ? "b" : size == 1 ? "h" : "";
        int sf = (size == 3) ? 1 : 0;
        char g1[8], g2[8], g3[8], g4[8];
        if (b21 && b23) { /* CAS single: A=bit22, L=bit15 */
            const char *ord = b22 ? (((w >> 15) & 1) ? "al" : "a") : (((w >> 15) & 1) ? "l" : "");
            if (((w >> 10) & 0x1F) != 0x1F) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            arm_reg(g1, sizeof g1, sf, rs, false);
            arm_reg(g2, sizeof g2, sf, rd, false);
            arm_reg(b2, sizeof b2, 1, rn, true);
            snprintf(o->mnemonic, sizeof o->mnemonic, "cas%s%s", ord, ssz);
            snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", g1, g2, b2);
            set_text(o); return 4;
        }
        if (b21 && !b23 && !((w >> 31) & 1)) { /* CASP: bit30=size, regs even */
            const char *ord = b22 ? (((w >> 15) & 1) ? "al" : "a") : (((w >> 15) & 1) ? "l" : "");
            int psf = (w >> 30) & 1;
            if ((((w >> 10) & 0x1F) != 0x1F) || (rs & 1) || (rd & 1)) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            arm_reg(g1, sizeof g1, psf, rs, false);
            arm_reg(g2, sizeof g2, psf, rs + 1, false);
            arm_reg(g3, sizeof g3, psf, rd, false);
            arm_reg(g4, sizeof g4, psf, rd + 1, false);
            arm_reg(b2, sizeof b2, 1, rn, true);
            snprintf(o->mnemonic, sizeof o->mnemonic, "casp%s", ord);
            snprintf(o->operands, sizeof o->operands, "%s, %s, %s, %s, [%s]", g1, g2, g3, g4, b2);
            set_text(o); return 4;
        }
        if (b21 && !b23 && ((w >> 31) & 1)) { /* STXP/LDXP */
            int psf = (w >> 30) & 1;
            int rt2 = (w >> 10) & 31;
            int o0 = (w >> 15) & 1;
            if (rt2 != rd + 1 || (!b22 && (rs == rd || rs == rt2))) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            arm_reg(g3, sizeof g3, psf, rd, false);
            arm_reg(g4, sizeof g4, psf, rd + 1, false);
            arm_reg(b2, sizeof b2, 1, rn, true);
            if (b22) { /* LDXP */
                if (rs != 31) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", o0 ? "ldaxp" : "ldxp");
                snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", g3, g4, b2);
            } else { /* STXP */
                arm_reg(g1, sizeof g1, 0, rs, false);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", o0 ? "stlxp" : "stxp");
                snprintf(o->operands, sizeof o->operands, "%s, %s, %s, [%s]", g1, g3, g4, b2);
            }
            set_text(o); return 4;
        }
        if (!b21 && b23) { /* LDAR/STLR + relaxed LDLAR/STLLR */
            int o0 = (w >> 15) & 1;
            if (rs != 31 || (((w >> 10) & 0x1F) != 0x1F)) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            arm_reg(g2, sizeof g2, sf, rd, false);
            arm_reg(b2, sizeof b2, 1, rn, true);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s%s", b22 ? (o0 ? "ldar" : "ldlar") : (o0 ? "stlr" : "stllr"), ssz);
            snprintf(o->operands, sizeof o->operands, "%s, [%s]", g2, b2);
            set_text(o); return 4;
        }
        if (!b21 && !b23) { /* exclusives: L=bit22, o0=bit15 */
            int o0 = (w >> 15) & 1;
            if (((w >> 10) & 0x1F) != 0x1F) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            arm_reg(g2, sizeof g2, sf, rd, false);
            arm_reg(b2, sizeof b2, 1, rn, true);
            if (b22) {
                if (rs != 31) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                snprintf(o->mnemonic, sizeof o->mnemonic, "%sr%s", o0 ? "ldax" : "ldx", ssz);
                snprintf(o->operands, sizeof o->operands, "%s, [%s]", g2, b2);
            } else {
                arm_reg(g1, sizeof g1, 0, rs, false);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%sr%s", o0 ? "stlx" : "stx", ssz);
                snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", g1, g2, b2);
            }
            set_text(o); return 4;
        }
        o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
    }
    if (((w >> 24) & 0xFFu) == 0xC0u && ((w >> 18) & 15u) == 0u) { /* SME MOV/MOVAZ to/from ZA tile slice */
        int size = (int)((w >> 22) & 3u), dir = (int)((w >> 17) & 1u), q = (int)(((w >> 16) & 1u) && size == 3);
        int imm4 = (int)(w & 15u), tile, slice, sb;
        char suf = q ? 'q' : "bhsd"[size];
        if (((w >> 16) & 1u) && size != 3) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        if (!dir) {
            if ((w >> 4) & 1u) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            if (q) { tile = imm4; slice = 0; }
            else { sb = 4 - size; tile = imm4 >> sb; slice = imm4 & ((1 << sb) - 1); }
            snprintf(o->mnemonic, sizeof o->mnemonic, "mov");
            snprintf(o->operands, sizeof o->operands, "za%d%c.%c[w%u, %d], p%u/m, z%u.%c", tile, ((w >> 15) & 1u) ? 'v' : 'h', suf, 12u + ((w >> 13) & 3u), slice, (w >> 10) & 7u, (w >> 5) & 31u, suf);
        } else { /* from ZA: Zd = bits4-0, tile/slice = bits9-5 (bit9 set = MOVAZ, no predicate) */
            int ts = (int)((w >> 5) & 31u), low4 = ts & 15;
            if (q) { tile = low4; slice = 0; }
            else { sb = 4 - size; tile = low4 >> sb; slice = low4 & ((1 << sb) - 1); }
            if (ts & 16) {
                if ((w >> 10) & 7u) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                snprintf(o->mnemonic, sizeof o->mnemonic, "movaz");
                snprintf(o->operands, sizeof o->operands, "z%u.%c, za%d%c.%c[w%u, %d]", w & 31u, suf, tile, ((w >> 15) & 1u) ? 'v' : 'h', suf, 12u + ((w >> 13) & 3u), slice);
            } else {
                snprintf(o->mnemonic, sizeof o->mnemonic, "mov");
                snprintf(o->operands, sizeof o->operands, "z%u.%c, p%u/m, za%d%c.%c[w%u, %d]", w & 31u, suf, (w >> 10) & 7u, tile, ((w >> 15) & 1u) ? 'v' : 'h', suf, 12u + ((w >> 13) & 3u), slice);
            }
        }
        set_text(o); return 4;
    }
    if (((w >> 24) & 0xFFu) == 0xC0u && ((w >> 22) & 3u) == 1u && ((w >> 20) & 3u) == 0u && ((w >> 19) & 1u) == 1u && ((w >> 18) & 1u) == 1u && ((w >> 15) & 1u) == 0u && ((w >> 10) & 3u) == 0u && ((w >> 5) & 31u) == 31u && !(((w >> 16) & 1u) && !((w >> 17) & 1u))) { /* SME MOVT zt0 <-> GPR; bit16: mul-vl index form */
        char gb[16], zb2[24];
        if (((w >> 16) & 1u) != 0u) snprintf(gb, sizeof gb, "z%u", w & 31u);
        else arm_reg(gb, sizeof gb, 1, w & 31u, false);
        snprintf(o->mnemonic, sizeof o->mnemonic, "movt");
        if (((w >> 16) & 1u) == 0u) snprintf(zb2, sizeof zb2, "zt0[%u]", (unsigned)(((w >> 12) & 7u) << 3));
        else if (((w >> 12) & 7u) == 0u) snprintf(zb2, sizeof zb2, "zt0");
        else snprintf(zb2, sizeof zb2, "zt0[%u, mul vl]", (unsigned)((w >> 12) & 7u));
        if (((w >> 17) & 1u) == 0u) snprintf(o->operands, sizeof o->operands, "%s, %s", gb, zb2);
        else snprintf(o->operands, sizeof o->operands, "%s, %s", zb2, gb);
        set_text(o); return 4;
    }
    if (((w >> 24) & 0xFFu) == 0xC0u && ((w >> 19) & 7u) == 0u && ((w >> 18) & 1u) == 1u && ((w >> 16) & 1u) == 0u) { /* SME MOV/MOVAZ vector list <-> ZA */
        int size = (int)((w >> 22) & 3u), dir = (int)((w >> 17) & 1u);
        char suf = "bhsd"[size], list[48];
        list[0] = '\0';
        if (((w >> 12) & 1u)) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        if (((w >> 11) & 1u)) { /* za.d vgx form: bit10 = vgx4/range */
            int r4 = (int)((w >> 10) & 1u), wm = 8 + (int)((w >> 13) & 3u), zbase = dir ? (int)(w & 31u) : (int)((w >> 5) & 31u);
            if (size != 0 || ((w >> 15) & 1u) || (dir ? (((w >> 8) & 1u) != 0u) : (((w >> 3) & 3u) != 0u)) || (r4 ? (zbase & 3) : (zbase & 1))) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            if (r4) snprintf(list, sizeof list, "{ z%u.d - z%u.d }", (unsigned)zbase, (unsigned)(zbase + 3));
            else snprintf(list, sizeof list, "{ z%u.d, z%u.d }", (unsigned)zbase, (unsigned)(zbase + 1));
            if (!dir) {
                snprintf(o->mnemonic, sizeof o->mnemonic, "mov");
                snprintf(o->operands, sizeof o->operands, "za.d[w%u, %d, vgx%d], %s", (unsigned)wm, (int)(w & 7u), r4 ? 4 : 2, list);
            } else {
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", ((w >> 9) & 1u) ? "movaz" : "mov");
                snprintf(o->operands, sizeof o->operands, "%s, za.d[w%u, %d, vgx%d]", list, (unsigned)wm, (int)((w >> 5) & 7u), r4 ? 4 : 2);
            }
        } else { /* tile list form: bit10 = range4 */
            int span = ((w >> 10) & 1u) ? 4 : 2;
            int idx = dir ? (int)((w >> 5) & 15u) : (int)(w & 15u);
            int ob = span == 4 ? (size >= 2 ? 0 : 2 - size) : 3 - size;
            int tile = ob ? idx >> ob : idx;
            int base = (ob ? (idx & ((1 << ob) - 1)) : 0) * span;
            int wm = 12 + (int)((w >> 13) & 3u);
            int zbase = dir ? (int)(w & 31u) : (int)((w >> 5) & 31u);
            if (idx >= ((span == 4 && size < 3) ? 4 : 8) || (span == 4 ? (zbase & 3) : (zbase & 1)) || (!dir && (w & 16u))) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            if (span == 4) snprintf(list, sizeof list, "{ z%u.%c - z%u.%c }", (unsigned)zbase, suf, (unsigned)(zbase + 3), suf);
            else snprintf(list, sizeof list, "{ z%u.%c, z%u.%c }", (unsigned)zbase, suf, (unsigned)(zbase + 1), suf);
            if (!dir) {
                snprintf(o->mnemonic, sizeof o->mnemonic, "mov");
                snprintf(o->operands, sizeof o->operands, "za%u%c.%c[w%u, 0x%x:0x%x], %s", (unsigned)tile, ((w >> 15) & 1u) ? 'v' : 'h', suf, (unsigned)wm, base, base + span - 1, list);
            } else {
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", ((w >> 9) & 1u) ? "movaz" : "mov");
                snprintf(o->operands, sizeof o->operands, "%s, za%u%c.%c[w%u, 0x%x:0x%x]", list, (unsigned)tile, ((w >> 15) & 1u) ? 'v' : 'h', suf, (unsigned)wm, base, base + span - 1);
            }
        }
        set_text(o); return 4;
    }
    if (((w >> 24) & 0xFFu) == 0xC0u && ((w >> 23) & 1u) == 1u && ((w >> 21) & 1u) == 0u && ((w >> 19) & 1u) == 1u && ((w >> 10) & 3u) == 0u) { /* SME2 LUTI2/LUTI4 */
        int type = (int)((w >> 12) & 3u), sform = (int)((w >> 22) & 1u), b20 = (int)((w >> 20) & 1u), b14 = (int)((w >> 14) & 1u), b15 = (int)((w >> 15) & 1u);
        int lut2 = (int)((w >> 18) & 1u), zd = (int)(w & 31u), zn = (int)((w >> 5) & 31u), idx = 0;
        char suf, db[64];
        int bad = (type == 3);
        suf = "bhs"[type & 2 ? 2 : type];
        db[0] = '\0';
        if (sform) {
            if (!b20 && !lut2 && type == 0 && !((w >> 17) & 1u) && !((w >> 16) & 1u) && b14 && !b15) { /* LUTI6 single */
                snprintf(o->mnemonic, sizeof o->mnemonic, "luti6");
                snprintf(o->operands, sizeof o->operands, "z%u.%c, zt0, z%u", (unsigned)zd, suf, (unsigned)zn);
                set_text(o); return 4;
            }
            if (b20) bad = 1;
            if (!lut2) { if (!((w >> 17) & 1u)) bad = 1; idx = (int)((w >> 14) & 7u); }
            else idx = (int)((w >> 14) & 15u);
            snprintf(db, sizeof db, "z%u.%c", (unsigned)zd, suf);
        } else if (b14) { /* pair dest */
            if (type == 2 && b20) bad = 1;
            if (!lut2) { if (!((w >> 17) & 1u)) bad = 1; idx = (int)((w >> 15) & 3u); }
            else idx = (int)((w >> 15) & 7u);
            if (!b20) { if (zd & 1) bad = 1; snprintf(db, sizeof db, "{ z%u.%c, z%u.%c }", (unsigned)zd, suf, (unsigned)(zd + 1), suf); }
            else { if (zd & 8) bad = 1; snprintf(db, sizeof db, "{ z%u.%c, z%u.%c }", (unsigned)zd, suf, (unsigned)(zd + 8), suf); }
        } else if (b15) { /* range4 / quad-strided dest */
            if (type == 2 && b20) bad = 1;
            if (!lut2) { if (type == 0 || !((w >> 17) & 1u)) bad = 1; idx = (int)((w >> 16) & 1u); }
            else idx = (int)((w >> 16) & 3u);
            if (!b20) { if (zd & 3) bad = 1; snprintf(db, sizeof db, "{ z%u.%c - z%u.%c }", (unsigned)zd, suf, (unsigned)(zd + 3), suf); }
            else { if ((zd & 12) || zd > 19) bad = 1; snprintf(db, sizeof db, "{ z%u.%c, z%u.%c, z%u.%c, z%u.%c }", (unsigned)zd, suf, (unsigned)(zd + 4), suf, (unsigned)(zd + 8), suf, (unsigned)(zd + 12), suf); }
        } else if (b20 && type == 0 && !lut2 && ((w >> 17) & 1u) && !((w >> 16) & 1u)) { /* quad-stride dest, range3 index (LUTI6) */
            if ((zd & 12) || (zn & 3) || zn > 28) bad = 1;
            else {
                snprintf(db, sizeof db, "{ z%u.%c, z%u.%c, z%u.%c, z%u.%c }", (unsigned)zd, suf, (unsigned)(zd + 4), suf, (unsigned)(zd + 8), suf, (unsigned)(zd + 12), suf);
                snprintf(o->mnemonic, sizeof o->mnemonic, "luti6");
                snprintf(o->operands, sizeof o->operands, "%s, zt0, { z%u - z%u }", db, (unsigned)(zn >> 2), (unsigned)((zn >> 2) + 2));
                set_text(o); return 4;
            }
        } else if (!b20 && type == 0 && !lut2 && ((w >> 17) & 1u) && !((w >> 16) & 1u)) { /* range dest, range3 index (LUTI6) */
            if ((zd & 3) || (zn & 3) || zd > 28) bad = 1;
            else {
                snprintf(db, sizeof db, "{ z%u.%c - z%u.%c }", (unsigned)zd, suf, (unsigned)(zd + 3), suf);
                snprintf(o->mnemonic, sizeof o->mnemonic, "luti6");
                snprintf(o->operands, sizeof o->operands, "%s, zt0, { z%u - z%u }", db, (unsigned)(zn >> 2), (unsigned)((zn >> 2) + 2));
                set_text(o); return 4;
            }
        } else if (!b20 && type == 0 && !lut2 && ((w >> 17) & 1u) && ((w >> 16) & 1u)) { /* range dest, pair index (LUTI4) */
            if ((zd & 3) || (zn & 1) || zn > 30) bad = 1;
            else {
                snprintf(db, sizeof db, "{ z%u.%c - z%u.%c }", (unsigned)zd, suf, (unsigned)(zd + 3), suf);
                snprintf(o->mnemonic, sizeof o->mnemonic, "luti4");
                snprintf(o->operands, sizeof o->operands, "%s, zt0, { z%u, z%u }", db, (unsigned)zn, (unsigned)(zn + 1));
                set_text(o); return 4;
            }
        } else if (b20 && type == 0 && !lut2 && ((w >> 17) & 1u) && ((w >> 16) & 1u)) { /* quad-stride dest, pair index */
            if ((zd & 12) || (zn & 1) || zn > 30) bad = 1;
            else {
                snprintf(db, sizeof db, "{ z%u.%c, z%u.%c, z%u.%c, z%u.%c }", (unsigned)zd, suf, (unsigned)(zd + 4), suf, (unsigned)(zd + 8), suf, (unsigned)(zd + 12), suf);
                snprintf(o->mnemonic, sizeof o->mnemonic, "luti4");
                snprintf(o->operands, sizeof o->operands, "%s, zt0, { z%u, z%u }", db, (unsigned)zn, (unsigned)(zn + 1));
                set_text(o); return 4;
            }
        } else bad = 1;
        if (bad) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", lut2 ? "luti2" : "luti4");
        snprintf(o->operands, sizeof o->operands, "%s, zt0, z%u[%d]", db, (unsigned)zn, idx);
        set_text(o); return 4;
    }
    if (((w >> 24) & 0xFFu) == 0xC0u && ((w >> 23) & 1u) == 1u && ((w >> 20) & 1u) == 1u && ((w >> 21) & 1u) == 0u && ((w >> 19) & 1u) == 0u && ((w >> 18) & 1u) == 0u && ((w >> 17) & 1u) == 0u && ((w >> 3) & 3u) == 0u && (((w >> 22) & 1u) || !((w >> 2) & 1u))) { /* SME2 ADDHA/ADDVA */
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", ((w >> 16) & 1u) ? "addva" : "addha");
        snprintf(o->operands, sizeof o->operands, "za%u.%c, p%u/m, p%u/m, z%u.%c", w & 7u, ((w >> 22) & 1u) ? 'd' : 's', (w >> 10) & 7u, (w >> 13) & 7u, (w >> 5) & 31u, ((w >> 22) & 1u) ? 'd' : 's');
        set_text(o); return 4;
    }
    if (((w >> 24) & 0xFFu) == 0xC1u) { /* SME lane/vector outer products */
        int T = (int)((w >> 22) & 3u), M = (int)((w >> 20) & 3u);
        int zm = (int)((w >> 16) & 15u), zn = (int)((w >> 5) & 31u), wf = 8 + (int)((w >> 13) & 3u);
        int b12 = (int)((w >> 12) & 1u), b1110 = (int)((w >> 10) & 3u), sub43 = (int)((w >> 3) & 3u);
        static const char *const IT[8] = {"smlall", "usmlall", "smlsll", NULL, "umlall", "sumlall", "umlsll", NULL};
        const char *mn = NULL;
        char db[40], zb[48], mb[32];
        db[0] = '\0'; zb[0] = '\0'; mb[0] = '\0';
        if (T == 0 && M >= 2 && b12 && b1110 == 0 && !((w >> 15) & 1u)) { /* fdot/bfdot vector to ZA (T0) */
            char zsuf = sub43 == 1 ? 'h' : 's';
            char ssuf = (sub43 & 1) ? 'b' : 'h';
            if (M == 2) {
                snprintf(zb, sizeof zb, "{ z%u.%c, z%u.%c }", (unsigned)zn, ssuf, (unsigned)((zn + 1) & 31), ssuf);
                snprintf(db, sizeof db, "za.%c[w%d, %u, vgx2]", zsuf, wf, w & 7u);
            } else {
                if (zn + 3 <= 31) snprintf(zb, sizeof zb, "{ z%u.%c - z%u.%c }", (unsigned)zn, ssuf, (unsigned)(zn + 3), ssuf);
                else snprintf(zb, sizeof zb, "{ z%u.%c, z%u.%c, z%u.%c, z%u.%c }", (unsigned)zn, ssuf, (unsigned)((zn + 1) & 31), ssuf, (unsigned)((zn + 2) & 31), ssuf, (unsigned)((zn + 3) & 31), ssuf);
                snprintf(db, sizeof db, "za.%c[w%d, %u, vgx4]", zsuf, wf, w & 7u);
            }
            snprintf(mb, sizeof mb, "z%u.%c", (unsigned)zm, ssuf);
            mn = sub43 == 2 ? "bfdot" : "fdot";
            goto print_c1;
        }
        if ((T == 1 || T == 3) && M >= 2 && b12 && b1110 == 1 && !((w >> 15) & 1u) && !(sub43 & 1)) { /* sdot/udot to ZA (even sub) */
            int zb16 = (M == 3) ? 16 : 0;
            mn = (sub43 & 2) ? "udot" : "sdot";
            if (T == 3 && (zm & 1)) { /* range4 lists */
                int zbase = zb16 + (zm & ~1);
                if ((zbase & 3) || zbase + 3 > 31 || (zn & 3) || zn + 3 > 31) mn = NULL;
                snprintf(zb, sizeof zb, "{ z%u.h - z%u.h }", (unsigned)(zn & ~3), (unsigned)((zn & ~3) + 3));
                snprintf(mb, sizeof mb, "{ z%d.h - z%d.h }", zbase, zbase + 3);
                snprintf(db, sizeof db, "za.d[w%d, %u, vgx4]", wf, w & 7u);
            } else if (M == 2 || T == 3) {
                if (T == 3 && (zn & 1)) mn = NULL;
                snprintf(zb, sizeof zb, "{ z%u.h, z%u.h }", (unsigned)zn, (unsigned)((zn + 1) & 31));
                snprintf(db, sizeof db, "za.d[w%d, %u, vgx2]", wf, w & 7u);
            } else {
                if (zn + 3 <= 31) snprintf(zb, sizeof zb, "{ z%u.h - z%u.h }", (unsigned)zn, (unsigned)(zn + 3));
                else snprintf(zb, sizeof zb, "{ z%u.h, z%u.h, z%u.h, z%u.h }", (unsigned)zn, (unsigned)((zn + 1) & 31), (unsigned)((zn + 2) & 31), (unsigned)((zn + 3) & 31));
                snprintf(db, sizeof db, "za.d[w%d, %u, vgx4]", wf, w & 7u);
            }
            if (!(T == 3 && (zm & 1))) {
                if (T == 1) snprintf(mb, sizeof mb, "z%u.h", (unsigned)zm);
                else snprintf(mb, sizeof mb, "{ z%u.h, z%u.h }", (unsigned)(zb16 + (zm & ~1)), (unsigned)((zb16 + (zm & ~1) + 1) & 31));
            }
            goto print_c1;
        }
        if ((T == 1 || T == 3) && M >= 2 && b12 && !((w >> 15) & 1u) && (b1110 == 2 || (b1110 == 3 && T == 1 && sub43 < 2) || (b1110 == 0 && T == 3 && (sub43 & 1)))) { /* fmla/bfmla vector to ZA (odd T) */
            static const char *const AZ13[4] = {"fmla", "fmls", "add", "sub"};
            static const char *const BF13[2] = {"bfmla", "bfmls"};
            int zb16 = (M == 3) ? 16 : 0;
            char suf13 = b1110 == 2 ? 'd' : 'h';
            mn = b1110 == 2 ? AZ13[sub43] : b1110 == 0 ? (sub43 == 1 ? "bfmla" : "bfmls") : BF13[sub43];
            if (T == 3 && (zm & 1)) { /* range4 lists */
                int zbase = zb16 + (zm & ~1);
                if ((zn & 3) || zn + 3 > 31 || (zbase & 3) || zbase + 3 > 31) mn = NULL;
                snprintf(zb, sizeof zb, "{ z%u.%c - z%u.%c }", (unsigned)(zn & ~3), suf13, (unsigned)((zn & ~3) + 3), suf13);
                snprintf(mb, sizeof mb, "{ z%d.%c - z%d.%c }", zbase, suf13, zbase + 3, suf13);
                snprintf(db, sizeof db, "za.%c[w%d, %u, vgx4]", suf13, wf, w & 7u);
            } else if (M == 2 || T == 3) {
                if (T == 3 && (zn & 1)) mn = NULL;
                snprintf(zb, sizeof zb, "{ z%u.%c, z%u.%c }", (unsigned)zn, suf13, (unsigned)((zn + 1) & 31), suf13);
                snprintf(db, sizeof db, "za.%c[w%d, %u, vgx2]", suf13, wf, w & 7u);
            } else {
                if (zn + 3 <= 31) snprintf(zb, sizeof zb, "{ z%u.%c - z%u.%c }", (unsigned)zn, suf13, (unsigned)(zn + 3), suf13);
                else snprintf(zb, sizeof zb, "{ z%u.%c, z%u.%c, z%u.%c, z%u.%c }", (unsigned)zn, suf13, (unsigned)((zn + 1) & 31), suf13, (unsigned)((zn + 2) & 31), suf13, (unsigned)((zn + 3) & 31), suf13);
                snprintf(db, sizeof db, "za.%c[w%d, %u, vgx4]", suf13, wf, w & 7u);
            }
            if (!(T == 3 && (zm & 1))) {
                if (T == 1) snprintf(mb, sizeof mb, "z%u.%c", (unsigned)zm, suf13);
                else snprintf(mb, sizeof mb, "{ z%u.%c, z%u.%c }", (unsigned)(zb16 + (zm & ~1)), suf13, (unsigned)((zb16 + (zm & ~1) + 1) & 31), suf13);
            }
            goto print_c1;
        }
        if (T == 2 && M >= 2 && b12 && b1110 == 0 && !((w >> 15) & 1u)) { /* fdot/fmla/bfdot/fmls vector to ZA (T2) */
            static const char *const T2V[4] = {"fdot", "fmla", "bfdot", "fmls"};
            int zb16 = (M == 3) ? 16 : 0;
            int zbase = zb16 + (zm & ~1);
            mn = T2V[sub43];
            if (zm & 1) { /* range4 lists */
                if (zn & 1) { /* za.h .b range form (sub0) / za.s fdot (sub2) */
                    if (sub43 != 0 && sub43 != 2) mn = NULL;
                    else if (sub43 == 2) mn = "fdot";
                    if ((zbase & 3) || zbase + 3 > 31) mn = NULL;
                    snprintf(zb, sizeof zb, "{ z%u.b - z%u.b }", (unsigned)(zn & ~3), (unsigned)((zn & ~3) + 3));
                    snprintf(mb, sizeof mb, "{ z%d.b - z%d.b }", zbase, zbase + 3);
                    snprintf(db, sizeof db, "za.%c[w%d, %u, vgx4]", sub43 == 2 ? 's' : 'h', wf, w & 7u);
                } else {
                    if ((zbase & 3) || zbase + 3 > 31 || (zn & 3) || zn + 3 > 31) mn = NULL;
                    snprintf(zb, sizeof zb, "{ z%u.h - z%u.h }", (unsigned)(zn & ~3), (unsigned)((zn & ~3) + 3));
                    snprintf(mb, sizeof mb, "{ z%d.h - z%d.h }", zbase, zbase + 3);
                    snprintf(db, sizeof db, "za.%c[w%d, %u, vgx4]", (sub43 & 1) ? 'h' : 's', wf, w & 7u);
                }
            } else if (zn & 1) { /* za.h .b form (sub0) / za.s fdot (sub2) */
                if (sub43 != 0 && sub43 != 2) mn = NULL;
                else if (sub43 == 2) mn = "fdot";
                snprintf(zb, sizeof zb, "{ z%u.b, z%u.b }", (unsigned)(zn & ~1), (unsigned)((zn & ~1) + 1));
                snprintf(mb, sizeof mb, "{ z%u.b, z%u.b }", (unsigned)zbase, (unsigned)(zbase + 1));
                snprintf(db, sizeof db, "za.%c[w%d, %u, vgx2]", sub43 == 2 ? 's' : 'h', wf, w & 7u);
            } else {
                snprintf(zb, sizeof zb, "{ z%u.h, z%u.h }", (unsigned)zn, (unsigned)((zn + 1) & 31));
                snprintf(mb, sizeof mb, "{ z%u.h, z%u.h }", (unsigned)zbase, (unsigned)(zbase + 1));
                snprintf(db, sizeof db, "za.%c[w%d, %u, vgx2]", (sub43 & 1) ? 'h' : 's', wf, w & 7u);
            }
            goto print_c1;
        }
        if (b12 && b1110 == 1 && !((w >> 15) & 1u) && M >= 2) { /* dot-vec to ZA */
            static const char *const DV0[4] = {"sdot", "usdot", "udot", "sudot"};
            static const char *const DV2[4] = {"sdot", "usdot", "udot", NULL};
            char suf = (T & 1) ? 'h' : 'b';
            mn = T == 0 ? DV0[sub43] : T == 2 ? DV2[sub43] : sub43 == 1 ? "sdot" : sub43 == 3 ? "udot" : NULL;
            if (T >= 2) {
                int range = zm & 1, zbase = (M == 3 ? 16 : 0) + (zm & ~1);
                if (range) {
                    if ((zbase & 3) || zbase + 3 > 31 || (zn & 3) || zn + 3 > 31) mn = NULL;
                    snprintf(zb, sizeof zb, "{ z%u.%c - z%u.%c }", (unsigned)zn, suf, (unsigned)(zn + 3), suf);
                    snprintf(mb, sizeof mb, "{ z%d.%c - z%d.%c }", zbase, suf, zbase + 3, suf);
                    snprintf(db, sizeof db, "za.s[w%d, %u, vgx4]", wf, w & 7u);
                } else {
                    if (zbase + 1 > 31 || zn + 1 > 31 || (zn & 1)) mn = NULL;
                    snprintf(zb, sizeof zb, "{ z%u.%c, z%u.%c }", (unsigned)zn, suf, (unsigned)(zn + 1), suf);
                    snprintf(mb, sizeof mb, "{ z%d.%c, z%d.%c }", zbase, suf, zbase + 1, suf);
                    snprintf(db, sizeof db, "za.s[w%d, %u, vgx2]", wf, w & 7u);
                }
            } else if (M == 2) {
                snprintf(zb, sizeof zb, "{ z%u.%c, z%u.%c }", (unsigned)zn, suf, (unsigned)((zn + 1) & 31), suf);
                snprintf(mb, sizeof mb, "z%u.%c", (unsigned)zm, suf);
                snprintf(db, sizeof db, "za.s[w%d, %u, vgx2]", wf, w & 7u);
            } else {
                int i;
                if (zn + 3 <= 31) snprintf(zb, sizeof zb, "{ z%u.%c - z%u.%c }", (unsigned)zn, suf, (unsigned)(zn + 3), suf);
                else { zb[0] = '\0'; for (i = 0; i < 4; i++) { char t[16]; snprintf(t, sizeof t, "%s z%u.%c", i ? "," : "{", (unsigned)((zn + i) & 31), suf); strncat(zb, t, sizeof zb - strlen(zb) - 1); } strncat(zb, " }", sizeof zb - strlen(zb) - 1); }
                snprintf(mb, sizeof mb, "z%u.%c", (unsigned)zm, suf);
                snprintf(db, sizeof db, "za.s[w%d, %u, vgx4]", wf, w & 7u);
            }
            goto print_c1;
        }
        if (T == 0 && M >= 2 && b12 && b1110 == 3 && !((w >> 15) & 1u) && sub43 < 2) { /* fmla/fmls FP16 vector to ZA */
            static const char *const AZH[4] = {"fmla", "fmls", "add", "sub"};
            mn = AZH[sub43];
            if (M == 2) {
                snprintf(zb, sizeof zb, "{ z%u.h, z%u.h }", (unsigned)zn, (unsigned)((zn + 1) & 31));
                snprintf(db, sizeof db, "za.h[w%d, %u, vgx2]", wf, w & 7u);
            } else {
                if (zn + 3 <= 31) snprintf(zb, sizeof zb, "{ z%u.h - z%u.h }", (unsigned)zn, (unsigned)(zn + 3));
                else snprintf(zb, sizeof zb, "{ z%u.h, z%u.h, z%u.h, z%u.h }", (unsigned)zn, (unsigned)((zn + 1) & 31), (unsigned)((zn + 2) & 31), (unsigned)((zn + 3) & 31));
                snprintf(db, sizeof db, "za.h[w%d, %u, vgx4]", wf, w & 7u);
            }
            snprintf(mb, sizeof mb, "z%u.h", (unsigned)zm);
            goto print_c1;
        }
        if (b12 && !((w >> 15) & 1u) && M >= 2 && (T == 0 || T == 2 || T == 3) && (b1110 == 2 || (b1110 == 3 && M == 2))) { /* add/sub/fadd/fsub to ZA */
            static const char *const AZ[4] = {"fmla", "fmls", "add", "sub"};
            static const char *const AZ2[4] = {"fadd", "fsub", "add", "sub"};
            unsigned lo = w & 7u; /* slice is bits2-0 (oracle sweep) */
            int range4 = (T == 2 && (zm & 1)); /* zm bit0 selects range4 lists */
            if (b1110 == 3) {
                char suf2;
                int range4b = ((T == 2 || T == 3) && (zm & 1) && M == 2);
                if (!range4b && (M != 2 || (zm != 0 && zm != 4) || (zn & 1) || (T == 3 && zm == 4 && sub43 > 1))) mn = NULL;
                else if (range4b && (sub43 > 1 || (zm & 10) || (zn & 3))) mn = NULL;
                else if (range4b && T == 3 && sub43 != 0) mn = NULL;
                else mn = range4b ? ((T == 3 && (zm & 4)) ? "bfadd" : AZ2[sub43]) : ((T == 3 && zm == 4) ? (sub43 == 0 ? "bfadd" : "bfsub") : AZ2[sub43]);
                suf2 = (zm & 4) ? 'h' : (T == 3 ? 'd' : 's');
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn ? mn : ".word");
                if (!mn) { o->valid = false; snprintf(o->operands, sizeof o->operands, "0x%08x", w); }
                else if (range4b) snprintf(o->operands, sizeof o->operands, "za.%c[w%d, %u, vgx4], { z%u.%c - z%u.%c }", suf2, wf, lo, (unsigned)(zn & ~3), suf2, (unsigned)((zn & ~3) + 3), suf2);
                else snprintf(o->operands, sizeof o->operands, "za.%c[w%d, %u, vgx2], { z%u.%c, z%u.%c }", suf2, wf, lo, (unsigned)zn, suf2, (unsigned)((zn + 1) & 31), suf2);
                set_text(o); return 4;
            }
            mn = AZ[sub43];
            if (T == 3) mn = NULL;
            if (range4 && ((((M == 3 ? 16 : 0) + (zm & ~1)) & 3) || (zn & 3) || zn + 3 > 31)) mn = NULL;
            if (!range4 && T != 0 && (zn & 1)) mn = NULL;
            if (range4) snprintf(zb, sizeof zb, "{ z%u.s - z%u.s }", (unsigned)(zn & ~3), (unsigned)(zn & ~3) + 3u);
            else if (M == 2 || T == 2) snprintf(zb, sizeof zb, "{ z%u.s, z%u.s }", (unsigned)zn, (unsigned)((zn + 1) & 31));
            else { int i; if (zn + 3 <= 31) snprintf(zb, sizeof zb, "{ z%u.s - z%u.s }", (unsigned)zn, (unsigned)(zn + 3)); else { zb[0] = '\0'; for (i = 0; i < 4; i++) { char t[16]; snprintf(t, sizeof t, "%s z%u.s", i ? "," : "{", (unsigned)((zn + i) & 31)); strncat(zb, t, sizeof zb - strlen(zb) - 1); } strncat(zb, " }", sizeof zb - strlen(zb) - 1); } }
            if (range4) snprintf(mb, sizeof mb, "{ z%u.s - z%u.s }", (unsigned)((M == 3 ? 16 : 0) + (zm & ~1)), (unsigned)((M == 3 ? 16 : 0) + (zm & ~1) + 3));
            else if (T == 2 && M == 3) snprintf(mb, sizeof mb, "{ z%u.s, z%u.s }", (unsigned)(16 + (zm & ~1)), (unsigned)((16 + (zm & ~1) + 1) & 31));
            else if (T == 2) snprintf(mb, sizeof mb, "{ z%u.s, z%u.s }", (unsigned)zm, (unsigned)(zm + 1));
            else snprintf(mb, sizeof mb, "z%u.s", (unsigned)zm);
            snprintf(db, sizeof db, "za.s[w%d, %u, vgx%c]", wf, lo, (range4 || (M == 3 && T != 2)) ? '4' : '2');
            goto print_c1;
        }
        if (T >= 2 && b12 && M <= 1) { /* fmlal lane forms */
            static const char *const FE[4] = {"fmlal", "fmlsl", "bfmlal", "bfmlsl"};
            static const char *const FO[4] = {"smlal", "smlsl", "umlal", "umlsl"};
            unsigned lo = (w & 3u) * 2u;
            mn = (T & 1) ? FO[sub43] : FE[sub43];
            if (M == 1 && (zn & 1) && ((T == 3 && !((w >> 15) & 1u) && sub43 < 2) || (T == 2 && ((w >> 15) & 1u) && sub43 < 2))) { /* fvdot (T3 sub<2) / fmlal range (T2) zn-odd forms */
                if (T == 3) {
                    mn = "fvdot";
                    snprintf(db, sizeof db, "za.h[w%d, %u, vgx2]", wf, w & 7u);
                    snprintf(zb, sizeof zb, "{ z%u.b, z%u.b }", (unsigned)(zn & ~1), (unsigned)((zn & ~1) + 1));
                    snprintf(mb, sizeof mb, "z%u.b[%u]", (unsigned)zm, (unsigned)((b1110 << 1) | (sub43 & 1)));
                } else {
                    mn = "fmlal";
                    snprintf(db, sizeof db, "za.h[w%d, 0x%x:0x%x, vgx4]", wf, lo, lo + 1u);
                    snprintf(zb, sizeof zb, "{ z%u.b - z%u.b }", (unsigned)(zn & ~3), (unsigned)((zn & ~3) + 3));
                    snprintf(mb, sizeof mb, "z%u.b[%u]", (unsigned)zm, (unsigned)((b1110 << 2) | ((sub43 & 1) << 1) | ((w >> 2) & 1u)));
                }
                goto print_c1;
            }
            if (M == 1 && (zn & 1) && T == 2 && !((w >> 15) & 1u) && sub43 >= 2) { /* fmlal pair lane (T2 zn-odd) */
                mn = "fmlal";
                snprintf(db, sizeof db, "za.h[w%d, 0x%x:0x%x, vgx2]", wf, lo, lo + 1u);
                snprintf(zb, sizeof zb, "{ z%u.b, z%u.b }", (unsigned)(zn & ~1), (unsigned)((zn & ~1) + 1));
                snprintf(mb, sizeof mb, "z%u.b[%u]", (unsigned)zm, (unsigned)((b1110 << 2) | ((sub43 & 1) << 1) | ((w >> 2) & 1u)));
                goto print_c1;
            }
            if (M == 0) {
                lo = (w & 7u) * 2u; /* M0: slice field is bits2-0 */
                snprintf(zb, sizeof zb, "z%u.h", (unsigned)zn);
                snprintf(mb, sizeof mb, "z%u.h[%u]", (unsigned)zm, (((w >> 15) & 1u) << 2) | ((w >> 10) & 3u));
                snprintf(db, sizeof db, "za.s[w%d, 0x%x:0x%x]", wf, lo, lo + 1);
            } else {
                if (zn & 1) mn = NULL;
                if (!((w >> 15) & 1u)) {
                    snprintf(zb, sizeof zb, "{ z%u.h, z%u.h }", (unsigned)(zn & ~1), (unsigned)((zn & ~1) + 1));
                    snprintf(db, sizeof db, "za.s[w%d, 0x%x:0x%x, vgx2]", wf, lo, lo + 1);
                } else {
                    if ((zn & 3) >= 2) mn = NULL;
                    snprintf(zb, sizeof zb, "{ z%u.h - z%u.h }", (unsigned)(zn & ~3), (unsigned)((zn & ~3) + 3));
                    snprintf(db, sizeof db, "za.s[w%d, 0x%x:0x%x, vgx4]", wf, lo, lo + 1);
                }
                snprintf(mb, sizeof mb, "z%u.h[%u]", (unsigned)zm, (((w >> 10) & 3u) << 1) | ((w >> 2) & 1u));
            }
            goto print_c1;
        }
        if (!b12 && !((w >> 15) & 1u) && M >= 2 && !(T == 1 && M == 1) && (b1110 == 2 || (b1110 == 3 && M == 2))) { /* fmlal family to ZA */
            static const char *const FE[4] = {"fmlal", "fmlsl", "bfmlal", "bfmlsl"};
            static const char *const FO[4] = {"smlal", "smlsl", "umlal", "umlsl"};
            unsigned lo = (w & 3u) * 2u;
            mn = (T & 1) ? FO[sub43] : FE[sub43];
            if (((w >> 2) & 1u) && b1110 == 2 && T == 0) { /* za.h .b variant, fmlal only */
                if (sub43 != 0) mn = NULL;
                if (M == 2) {
                    snprintf(zb, sizeof zb, "{ z%u.b, z%u.b }", (unsigned)zn, (unsigned)((zn + 1) & 31));
                    snprintf(db, sizeof db, "za.h[w%d, 0x%x:0x%x, vgx2]", wf, lo, lo + 1);
                } else {
                    if (zn + 3 <= 31) snprintf(zb, sizeof zb, "{ z%u.b - z%u.b }", (unsigned)zn, (unsigned)(zn + 3));
                    else snprintf(zb, sizeof zb, "{ z%u.b, z%u.b, z%u.b, z%u.b }", (unsigned)zn, (unsigned)((zn + 1) & 31), (unsigned)((zn + 2) & 31), (unsigned)((zn + 3) & 31));
                    snprintf(db, sizeof db, "za.h[w%d, 0x%x:0x%x, vgx4]", wf, lo, lo + 1);
                }
                snprintf(mb, sizeof mb, "z%u.b", (unsigned)zm);
                goto print_c1;
            }
            if (((w >> 2) & 1u) && b1110 != 3) mn = NULL;
            if (b1110 == 3) { lo = (w & 7u) * 2u; /* singles: slice field is bits2-0 */
                if (T >= 2) mn = NULL;
                snprintf(zb, sizeof zb, "z%u.h", (unsigned)zn);
                snprintf(mb, sizeof mb, "z%u.h", (unsigned)zm);
                snprintf(db, sizeof db, "za.s[w%d, 0x%x:0x%x]", wf, lo, lo + 1);
            } else if (T >= 2) {
                int range = zm & 1, zbase = (M == 3 ? 16 : 0) + (zm & ~1);
                if (T == 2 && !range && (zn & 1)) { /* za.h .b variant, fmlal only */
                    if (sub43 != 0) mn = NULL;
                    snprintf(zb, sizeof zb, "{ z%u.b, z%u.b }", (unsigned)(zn & ~1), (unsigned)((zn & ~1) + 1));
                    snprintf(mb, sizeof mb, "{ z%d.b, z%d.b }", zbase, zbase + 1);
                    snprintf(db, sizeof db, "za.h[w%d, 0x%x:0x%x, vgx2]", wf, lo, lo + 1);
                    goto print_c1;
                }
                if (range && T == 2 && (zn & 1)) { /* za.h .b range variant, fmlal only */
                    if (sub43 != 0) mn = NULL; else mn = "fmlal";
                    if ((zbase & 3) || zbase + 3 > 31 || ((w >> 2) & 1u)) mn = NULL;
                    snprintf(zb, sizeof zb, "{ z%u.b - z%u.b }", (unsigned)(zn & ~3), (unsigned)((zn & ~3) + 3));
                    snprintf(mb, sizeof mb, "{ z%d.b - z%d.b }", zbase, zbase + 3);
                    snprintf(db, sizeof db, "za.h[w%d, 0x%x:0x%x, vgx4]", wf, lo, lo + 1);
                    goto print_c1;
                }
                if (range) {
                    if ((zbase & 3) || zbase + 3 > 31 || (zn & 3) || zn + 3 > 31) mn = NULL;
                    snprintf(zb, sizeof zb, "{ z%u.h - z%u.h }", (unsigned)zn, (unsigned)(zn + 3));
                    snprintf(mb, sizeof mb, "{ z%d.h - z%d.h }", zbase, zbase + 3);
                    snprintf(db, sizeof db, "za.s[w%d, 0x%x:0x%x, vgx4]", wf, lo, lo + 1);
                } else {
                    if (zbase + 1 > 31 || zn + 1 > 31 || (zn & 1)) mn = NULL;
                    snprintf(zb, sizeof zb, "{ z%u.h, z%u.h }", (unsigned)zn, (unsigned)(zn + 1));
                    snprintf(mb, sizeof mb, "{ z%d.h, z%d.h }", zbase, zbase + 1);
                    snprintf(db, sizeof db, "za.s[w%d, 0x%x:0x%x, vgx2]", wf, lo, lo + 1);
                }
            } else if (M == 2) {
                snprintf(zb, sizeof zb, "{ z%u.h, z%u.h }", (unsigned)zn, (unsigned)((zn + 1) & 31));
                snprintf(mb, sizeof mb, "z%u.h", (unsigned)zm);
                snprintf(db, sizeof db, "za.s[w%d, 0x%x:0x%x, vgx2]", wf, lo, lo + 1);
            } else {
                int i;
                if (zn + 3 <= 31) snprintf(zb, sizeof zb, "{ z%u.h - z%u.h }", (unsigned)zn, (unsigned)(zn + 3));
                else { zb[0] = '\0'; for (i = 0; i < 4; i++) { char t[16]; snprintf(t, sizeof t, "%s z%u.h", i ? "," : "{", (unsigned)((zn + i) & 31)); strncat(zb, t, sizeof zb - strlen(zb) - 1); } strncat(zb, " }", sizeof zb - strlen(zb) - 1); }
                snprintf(mb, sizeof mb, "z%u.h", (unsigned)zm);
                snprintf(db, sizeof db, "za.s[w%d, 0x%x:0x%x, vgx4]", wf, lo, lo + 1);
            }
            goto print_c1;
        }
        if (T == 0 && M == 2 && b1110 == 1 && !b12 && !((w >> 15) & 1u)) { /* smlall single-vector form */
            unsigned lo = (w & 3u) * 4u;
            mn = IT[(w >> 2) & 7u];
            snprintf(zb, sizeof zb, "z%u.b", (unsigned)zn);
            snprintf(mb, sizeof mb, "z%u.b", (unsigned)zm);
            snprintf(db, sizeof db, "za.s[w%d, 0x%x:0x%x]", wf, lo, lo + 3);
            goto print_c1;
        }
        if (((w >> 15) & 1u) && (M == 2 || M == 3) && ((w >> 13) & 3u) == 2 && b12 && b1110 <= 1 && !(T == 3 && b1110 == 1)) { /* uzp/zip vector pairs */
            int dst = (int)(w & 31u);
            char sufz = b1110 == 1 ? 'q' : "bhsd"[T];
            int zb16 = (M == 3) ? 16 : 0;
            mn = (w & 1u) ? "uzp" : "zip";
            if (b1110 == 1 && T != 0) mn = NULL;
            snprintf(db, sizeof db, "{ z%d.%c, z%d.%c }", dst & ~1, sufz, (dst & ~1) + 1, sufz);
            snprintf(zb, sizeof zb, "z%u.%c", (unsigned)zn, sufz);
            snprintf(mb, sizeof mb, "z%u.%c", (unsigned)(zb16 + zm), sufz);
            goto print_c1;
        }
        if (((w >> 15) & 1u) && (M == 2 || M == 3) && ((w >> 13) & 3u) == 2 && b12 && b1110 >= 1) { /* paired saturating narrowing shift */
            int dst = (int)(w & 31u);
            int opc5 = (int)((w >> 16) & 31u);
            int Rr = T == 2 ? 64 : 32;
            int imm = (b1110 == 1) ? (M == 3 ? 32 : 16) - opc5 : Rr - opc5;
            int desz = T == 1 ? 0 : 1;
            int ssz = T == 1 ? 2 : 3;
            if (imm >= 1) {
                if (b1110 == 1) {
                    if (T == 3) {
                        mn = (zn & 1) ? "uqrshr" : (M == 2 ? "sqrshr" : "sqrshru");
                        if (M == 3 && (zn & 1)) mn = NULL;
                        snprintf(db, sizeof db, "z%d.h", dst);
                        snprintf(zb, sizeof zb, "{ z%u.s, z%u.s }, #0x%x", (unsigned)(zn & ~1), (unsigned)((zn & ~1) + 1), (unsigned)imm);
                        snprintf(mb, sizeof mb, "");
                    }
                } else {
                    mn = (T == 0 || (zn & 3) == 3) ? NULL : (zn & 2) ? (b1110 == 2 ? "sqrshru" : "sqrshrun") : (zn & 1) ? (b1110 == 2 ? "uqrshr" : "uqrshrn") : (b1110 == 2 ? "sqrshr" : "sqrshrn");
                    snprintf(db, sizeof db, "z%d.%c", dst, "bhsd"[desz]);
                    snprintf(zb, sizeof zb, "{ z%u.%c - z%u.%c }, #0x%x", (unsigned)(zn & ~3), "bhsd"[ssz], (unsigned)((zn & ~3) + 3), "bhsd"[ssz], (unsigned)imm);
                    snprintf(mb, sizeof mb, "");
                }
                if (mn) { snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn); snprintf(o->operands, sizeof o->operands, "%s, %s", db, zb); set_text(o); return 4; }
            }
        }
        if (((w >> 15) & 1u) && ((w >> 13) & 3u) == 3 && b12 && (b1110 == 3 || b1110 == 1) && M >= 2 && T <= 1) { /* luti6 tile form */
            int dst = (int)(w & 31u);
            int zb16 = (M == 3) ? 16 : 0;
            mn = "luti6";
            if (b1110 == 1 && ((dst & 3) || dst > 28)) mn = NULL;
            if (b1110 != 1 && (dst & 15) >= 4) mn = NULL;
            if (b1110 == 1) snprintf(db, sizeof db, "{ z%d.h - z%d.h }", dst & ~3, (dst & ~3) + 3);
            else snprintf(db, sizeof db, "{ z%d.h, z%d.h, z%d.h, z%d.h }", dst, (dst + 4) & 31, (dst + 8) & 31, (dst + 12) & 31);
            snprintf(zb, sizeof zb, "{ z%u.h, z%u.h }", (unsigned)zn, (unsigned)((zn + 1) & 31));
            snprintf(mb, sizeof mb, "{ z%u, z%u }[%d]", (unsigned)((zb16 + zm) & 31), (unsigned)((zb16 + zm + 1) & 31), T);
            goto print_c1;
        }
        if (T == 3 && M <= 1 && b1110 >= 2 && (M == 1 || b12) && !((w >> 15) & 1u) && !(M == 1 && !b12 && (zn & 1))) { /* fvdotb/fvdott: oracle prints bare mnemonic */
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", sub43 < 2 ? "fvdotb" : "fvdott");
            o->operands[0] = '\0';
            set_text(o); return 4;
        }
        if ((M == 2 || M == 3) && ((w >> 15) & 1u) && b12 && ((w >> 13) & 3u) == 0) { /* sel (pn12-15; b12=1 space) */
            int dst = (int)(w & 31u);
            char psuf = "bhsd"[T];
            int range = zm & 1, zbase = (M == 3 ? 16 : 0) + (zm & ~1);
            if ((dst & 1) || (zn & 1)) mn = NULL;
            else if (range) {
                if ((dst & 3) || (zn & 3) || (zbase & 3) || dst + 3 > 31 || zn + 3 > 31 || zbase + 3 > 31) mn = NULL;
                else {
                    snprintf(o->mnemonic, sizeof o->mnemonic, "sel");
                    snprintf(o->operands, sizeof o->operands, "{ z%d.%c - z%d.%c }, pn%u, { z%u.%c - z%u.%c }, { z%d.%c - z%d.%c }",
                             dst, psuf, dst + 3, psuf, 8u + ((w >> 10) & 7u), (unsigned)zn, psuf, (unsigned)(zn + 3), psuf, zbase, psuf, zbase + 3, psuf);
                    set_text(o); return 4;
                }
            } else {
                if (zbase + 1 > 31) mn = NULL;
                else {
                    snprintf(o->mnemonic, sizeof o->mnemonic, "sel");
                    snprintf(o->operands, sizeof o->operands, "{ z%d.%c, z%d.%c }, pn%u, { z%u.%c, z%u.%c }, { z%d.%c, z%d.%c }",
                             dst, psuf, dst + 1, psuf, 8u + ((w >> 10) & 7u), (unsigned)zn, psuf, (unsigned)(zn + 1), psuf, zbase, psuf, zbase + 1, psuf);
                    set_text(o); return 4;
                }
            }
            goto print_c1;
        }
        if ((M == 2 || M == 3) && ((w >> 15) & 1u) && (!b12 || ((w >> 13) & 3u) == 1)) { /* vector-pair arithmetic / FCVT pair */
            int wf13 = (int)((w >> 13) & 3u), dst = (int)(w & 31u);
            char psuf = "bhsd"[T];
            int range = zm & 1, zbase = (M == 3 ? 16 : 0) + (zm & ~1), b5 = (int)((w >> 5) & 1u);
            if (wf13 == 3 && b1110 == 0) { /* FCVT family; Zm field selects sub-form */
                if (zm == 0) {
                    if (T == 2 && M == 2) { /* fcvt/fcvtl widening; dst bit0 selects l-suffix */
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", (dst & 1) ? "fcvtl" : "fcvt");
                        snprintf(o->operands, sizeof o->operands, "{ z%d.s, z%d.s }, z%u.h", dst & ~1, (dst & ~1) + 1, (unsigned)zn);
                        set_text(o); return 4;
                    }
                    if (T >= 2 || M == 3) mn = NULL;
                    else {
                        mn = T == 0 ? (b5 ? "fcvtn" : "fcvt") : (b5 ? "bfcvtn" : "bfcvt");
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
                        snprintf(o->operands, sizeof o->operands, "z%d.h, { z%d.s, z%d.s }", dst, (zn & ~1), (zn & ~1) + 1);
                        set_text(o); return 4;
                    }
                } else if (zm == 1 || zm == 2) { /* fcvtzs/fcvtzu or scvtf/ucvtf pair (M2) / range (M3), T0 only */
                    if (T != 0) mn = NULL;
                    else if (M == 2) {
                        if (dst & 1) mn = NULL;
                        else {
                            mn = zm == 1 ? (b5 ? "fcvtzu" : "fcvtzs") : (b5 ? "ucvtf" : "scvtf");
                            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
                            snprintf(o->operands, sizeof o->operands, "{ z%d.s, z%d.s }, { z%d.s, z%d.s }", dst, dst + 1, (zn & ~1), (zn & ~1) + 1);
                            set_text(o); return 4;
                        }
                    } else {
                        if ((dst & 3) || (zn & 3) >= 2 || dst + 3 > 31) mn = NULL;
                        else {
                            mn = zm == 1 ? (b5 ? "fcvtzu" : "fcvtzs") : (b5 ? "ucvtf" : "scvtf");
                            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
                            snprintf(o->operands, sizeof o->operands, "{ z%d.s - z%d.s }, { z%d.s - z%d.s }", dst, dst + 3, (zn & ~3), (zn & ~3) + 3);
                            set_text(o); return 4;
                        }
                    }
                } else if (zm == 4 && T < 2 && ((w >> 15) & 1u) && !b12 && (M == 2 || T == 0) && (M == 3 || !((w >> 5) & 1u))) { /* fcvt/bfcvt narrowing .b<-h; M3 src is .s range4 */
                    mn = T == 0 ? (b5 ? "fcvtn" : "fcvt") : (b5 ? "bfcvtn" : "bfcvt");
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
                    if (M == 3 && T == 0) snprintf(o->operands, sizeof o->operands, "z%d.b, { z%d.s - z%d.s }", dst, (zn & ~3), (zn & ~3) + 3);
                    else snprintf(o->operands, sizeof o->operands, "z%d.b, { z%d.h, z%d.h }", dst, (zn & ~1), (zn & ~1) + 1);
                    set_text(o); return 4;
                } else if (zm == 6 && ((w >> 15) & 1u)) { /* f1cvt (M2) / zip range (M3); dst bit0 selects l-suffix */
                    if (M == 3) {
                        if ((dst & 3) || (zn & 1)) mn = NULL;
                        else {
                            char sufz6 = "bhsd"[T];
                            snprintf(o->mnemonic, sizeof o->mnemonic, "zip");
                            snprintf(o->operands, sizeof o->operands, "{ z%d.%c - z%d.%c }, { z%u.%c - z%u.%c }", dst, sufz6, dst + 3, sufz6, (unsigned)(zn & ~3), sufz6, (unsigned)((zn & ~3) + 3), sufz6);
                            set_text(o); return 4;
                        }
                    } else if (M == 2) {
                        static const char *const CV6[4] = {"f1cvt", "bf1cvt", "f2cvt", "bf2cvt"};
                        char mnb6[16];
                        snprintf(mnb6, sizeof mnb6, "%s%s", CV6[T], (dst & 1) ? "l" : "");
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mnb6);
                        snprintf(o->operands, sizeof o->operands, "{ z%d.h, z%d.h }, z%u.b", dst & ~1, (dst & ~1) + 1, (unsigned)zn);
                        set_text(o); return 4;
                    }
                } else if (zm == 7 && T == 0 && M == 3 && ((w >> 15) & 1u)) { /* zip .q range */
                    if (!((dst & 3) || (zn & 1))) {
                        snprintf(o->mnemonic, sizeof o->mnemonic, "zip");
                        snprintf(o->operands, sizeof o->operands, "{ z%d.q - z%d.q }, { z%u.q - z%u.q }", dst, dst + 3, (unsigned)(zn & ~3), (unsigned)((zn & ~3) + 3));
                        set_text(o); return 4;
                    }
                } else if (T == 2 && (M == 2 || M == 3) && (zm == 8 || zm == 9 || zm == 10 || zm == 12) && ((w >> 15) & 1u) && !b12 && !(w & 1u) && !(zn & 1)) { /* frintn/frintp/frintm/frinta pair/range */
                    mn = zm == 8 ? "frintn" : zm == 9 ? "frintp" : zm == 10 ? "frintm" : "frinta";
                    if (M == 3) {
                        if (!((dst & 3) || (zn & 3))) {
                            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
                            snprintf(o->operands, sizeof o->operands, "{ z%d.s - z%d.s }, { z%u.s - z%u.s }", dst, dst + 3, (unsigned)(zn & ~3), (unsigned)((zn & ~3) + 3));
                            set_text(o); return 4;
                        }
                    } else {
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
                        snprintf(o->operands, sizeof o->operands, "{ z%d.s, z%d.s }, { z%d.s, z%d.s }", dst & ~1, (dst & ~1) + 1, (zn & ~1), (zn & ~1) + 1);
                        set_text(o); return 4;
                    }
                } else if (zm == 3) { /* sqcvt family; 'n' suffix at M3 when (zn&3)>=2 */
                    static const char *const SQ[4] = {"sqcvt", "sqcvtu", "sqcvt", "sqcvtu"};
                    char mnb[16];
                    if (((T & 1) && b5) || (M == 2 && T >= 2)) mn = NULL;
                    else {
                        const char *base = SQ[T];
                        if (b5 && !(T & 1)) base = "uqcvt";
                        snprintf(mnb, sizeof mnb, "%s%s", base, (M == 3 && ((zn & 3) >= 2)) ? "n" : "");
                        if (M == 2) {
                            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mnb);
                            snprintf(o->operands, sizeof o->operands, "z%d.h, { z%d.%c, z%d.%c }", dst, (zn & ~1), T >= 2 ? 'd' : 's', (zn & ~1) + 1, T >= 2 ? 'd' : 's');
                            set_text(o); return 4;
                        } else {
                            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mnb);
                            snprintf(o->operands, sizeof o->operands, "z%d.%c, { z%d.%c - z%d.%c }", dst, T >= 2 ? 'h' : 'b', (zn & ~3), T >= 2 ? 'd' : 's', (zn & ~3) + 3, T >= 2 ? 'd' : 's');
                            set_text(o); return 4;
                        }
                    }
                } else if (zm == 5 && T >= 1) { /* sunpk/uunpk */
                    if (M == 2) {
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", (dst & 1) ? "uunpk" : "sunpk");
                        snprintf(o->operands, sizeof o->operands, "{ z%d.%c, z%d.%c }, z%u.%c", dst & ~1, "bhsd"[T], (dst & ~1) + 1, "bhsd"[T], (unsigned)zn, "bhsd"[T - 1]);
                        set_text(o); return 4;
                    } else {
                        if ((dst & 3) >= 2 || (dst & ~3) + 3 > 31 || zn + 1 > 31 || (zn & 1)) mn = NULL;
                        else {
                            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", (dst & 1) ? "uunpk" : "sunpk");
                            snprintf(o->operands, sizeof o->operands, "{ z%d.%c - z%d.%c }, { z%u.%c, z%u.%c }", dst & ~3, "bhsd"[T], (dst & ~3) + 3, "bhsd"[T], (unsigned)zn, "bhsd"[T - 1], (unsigned)(zn + 1), "bhsd"[T - 1]);
                            set_text(o); return 4;
                        }
                    }
                }
            } else if (wf13 == 3 && (b1110 == 1 || b1110 == 2)) { /* fmul/bfmul: Zm bit0 selects pair/range lists */
                char fsuf = T == 0 ? 'h' : "bhsd"[T];
                const char *fmnm = T == 0 ? "bfmul" : "fmul";
                if (range) {
                    if ((dst & 3) || (zn & 3) || dst + 3 > 31 || (zn & ~3) + 3 > 31 || (b1110 == 1 && ((zbase & 3) || zbase + 3 > 31))) mn = NULL;
                    else {
                        mn = fmnm;
                        snprintf(db, sizeof db, "{ z%d.%c - z%d.%c }", dst, fsuf, dst + 3, fsuf);
                        snprintf(zb, sizeof zb, "{ z%u.%c - z%u.%c }", (unsigned)(zn & ~3), fsuf, (unsigned)((zn & ~3) + 3), fsuf);
                        if (b1110 == 1) snprintf(mb, sizeof mb, "{ z%d.%c - z%d.%c }", zbase, fsuf, zbase + 3, fsuf);
                        else snprintf(mb, sizeof mb, "z%d.%c", zbase >> 1, fsuf);
                    }
                } else {
                    if ((dst & 1) || (zn & 1) || zbase + 1 > 31) mn = NULL;
                    else {
                        mn = fmnm;
                        snprintf(db, sizeof db, "{ z%d.%c, z%d.%c }", dst, fsuf, dst + 1, fsuf);
                        snprintf(zb, sizeof zb, "{ z%u.%c, z%u.%c }", (unsigned)zn, fsuf, (unsigned)(zn + 1), fsuf);
                        if (b1110 == 1) snprintf(mb, sizeof mb, "{ z%d.%c, z%d.%c }", zbase, fsuf, zbase + 1, fsuf);
                        else snprintf(mb, sizeof mb, "z%d.%c", zbase >> 1, fsuf);
                    }
                }
            } else if (wf13 == 0) { /* sel */
                if ((dst & 1) || (zn & 1)) mn = NULL;
                else if (range) {
                    if ((dst & 3) || (zn & 3) || (zbase & 3) || dst + 3 > 31 || zn + 3 > 31 || zbase + 3 > 31) mn = NULL;
                    else {
                        snprintf(o->mnemonic, sizeof o->mnemonic, "sel");
                        snprintf(o->operands, sizeof o->operands, "{ z%d.%c - z%d.%c }, pn%u, { z%u.%c - z%u.%c }, { z%d.%c - z%d.%c }",
                                 dst, psuf, dst + 3, psuf, 8u + ((w >> 10) & 7u), (unsigned)zn, psuf, (unsigned)(zn + 3), psuf, zbase, psuf, zbase + 3, psuf);
                        set_text(o); return 4;
                    }
                } else {
                    if (zbase + 1 > 31) mn = NULL;
                    else {
                        snprintf(o->mnemonic, sizeof o->mnemonic, "sel");
                        snprintf(o->operands, sizeof o->operands, "{ z%d.%c, z%d.%c }, pn%u, { z%u.%c, z%u.%c }, { z%d.%c, z%d.%c }",
                                 dst, psuf, dst + 1, psuf, 8u + ((w >> 10) & 7u), (unsigned)zn, psuf, (unsigned)(zn + 1), psuf, zbase, psuf, zbase + 1, psuf);
                        set_text(o); return 4;
                    }
                }
            } else if (wf13 == 1) { /* smax/smin/umax/umin (b1110 even) or sqdmulh (b1110 odd); b1110 bit1 = range; b12=1: pair-list max family */
                if (((zn >> 1) & 15) == 8 && b5 && ((M == 2 && (!b1110 || b1110 == 2)) || (M == 3 && b12 && (!b1110 || b1110 == 2))) && !(b12 && (zm & 1))) { /* srshl/urshl pair (all T/M/b12) */
                    mn = (dst & 1) ? "urshl" : "srshl";
                    if (b1110 == 2) {
                        snprintf(db, sizeof db, "{ z%d.%c - z%d.%c }", dst & ~3, psuf, (dst & ~3) + 3, psuf);
                        snprintf(zb, sizeof zb, "{ z%d.%c - z%d.%c }", dst & ~3, psuf, (dst & ~3) + 3, psuf);
                    } else {
                        snprintf(db, sizeof db, "{ z%d.%c, z%d.%c }", dst & ~1, psuf, (dst & ~1) + 1, psuf);
                        snprintf(zb, sizeof zb, "{ z%d.%c, z%d.%c }", dst & ~1, psuf, (dst & ~1) + 1, psuf);
                    }
                    if (b12 && b1110 == 2) { if (zbase & 3) mn = NULL; snprintf(mb, sizeof mb, "{ z%d.%c - z%d.%c }", zbase, psuf, zbase + 3, psuf); }
                    else if (b12) snprintf(mb, sizeof mb, "{ z%d.%c, z%d.%c }", zbase, psuf, zbase + 1, psuf);
                    else snprintf(mb, sizeof mb, "z%u.%c", (unsigned)zm, psuf);
                } else if (b12) {
                    if ((zn >> 1) || (b1110 & 1) || (zm & 1)) mn = NULL;
                    else {
                        int mb16 = (M == 3 ? 16 : 0) + zm;
                        mn = (dst & 1) ? (b5 ? "umin" : "umax") : (b5 ? "smin" : "smax");
                        if (b1110 & 2) {
                            snprintf(db, sizeof db, "{ z%d.%c - z%d.%c }", dst & ~3, psuf, (dst & ~3) + 3, psuf);
                            snprintf(zb, sizeof zb, "{ z%u.%c - z%u.%c }", (unsigned)(zn & ~3), psuf, (unsigned)((zn & ~3) + 3), psuf);
                            snprintf(mb, sizeof mb, "{ z%d.%c - z%d.%c }", mb16, psuf, mb16 + 3, psuf);
                        } else {
                            snprintf(db, sizeof db, "{ z%d.%c, z%d.%c }", dst & ~1, psuf, (dst & ~1) + 1, psuf);
                            snprintf(zb, sizeof zb, "{ z%u.%c, z%u.%c }", (unsigned)(zn & ~1), psuf, (unsigned)((zn & ~1) + 1), psuf);
                            snprintf(mb, sizeof mb, "{ z%d.%c, z%d.%c }", mb16, psuf, mb16 + 1, psuf);
                        }
                    }
                }
                else if (M == 3) mn = NULL;
                else if (((zn >> 1) & 15) == 4 && !b1110 && M == 2 && T == 0) { /* bfmax/bfmin/bfmaxnm/bfminnm pair */
                    mn = (dst & 1) ? (b5 ? "bfminnm" : "bfmin") : (b5 ? "bfmaxnm" : "bfmax");
                    snprintf(db, sizeof db, "{ z%d.h, z%d.h }", dst & ~1, (dst & ~1) + 1);
                    snprintf(zb, sizeof zb, "{ z%d.h, z%d.h }", dst & ~1, (dst & ~1) + 1);
                    snprintf(mb, sizeof mb, "z%u.h", (unsigned)zm);
                } else if (((zn >> 1) & 15) == 6 && !b1110 && M == 2 && T == 0 && !(dst & 1)) { /* bfscale pair */
                    mn = "bfscale";
                    snprintf(db, sizeof db, "{ z%d.h, z%d.h }", dst & ~1, (dst & ~1) + 1);
                    snprintf(zb, sizeof zb, "{ z%d.h, z%d.h }", dst & ~1, (dst & ~1) + 1);
                    snprintf(mb, sizeof mb, "z%u.h", (unsigned)zm);
                } else if (((zn >> 1) & 15) == 12 && !b5 && !b1110 && M == 2 && T == 0 && !(dst & 1)) { /* add pair */
                    mn = "add";
                    snprintf(db, sizeof db, "{ z%d.b, z%d.b }", dst & ~1, (dst & ~1) + 1);
                    snprintf(zb, sizeof zb, "{ z%d.b, z%d.b }", dst & ~1, (dst & ~1) + 1);
                    snprintf(mb, sizeof mb, "z%u.b", (unsigned)zm);
                } else if (((zn >> 1) & 15)) mn = NULL;
                else if (b1110 & 1) {
                    if (b5 || (dst & 1)) mn = NULL;
                    else {
                        mn = "sqdmulh";
                        if (b1110 & 2) {
                            if ((dst & 3) >= 2 || (dst & ~3) + 3 > 31) mn = NULL;
                            else {
                                snprintf(db, sizeof db, "{ z%d.%c - z%d.%c }", dst & ~3, psuf, (dst & ~3) + 3, psuf);
                                snprintf(zb, sizeof zb, "{ z%d.%c - z%d.%c }", dst & ~3, psuf, (dst & ~3) + 3, psuf);
                            }
                        } else {
                            snprintf(db, sizeof db, "{ z%d.%c, z%d.%c }", dst, psuf, dst + 1, psuf);
                            snprintf(zb, sizeof zb, "{ z%d.%c, z%d.%c }", dst, psuf, dst + 1, psuf);
                        }
                        if (mn) snprintf(mb, sizeof mb, "z%u.%c", (unsigned)zm, psuf);
                    }
                } else {
                    mn = (dst & 1) ? (b5 ? "umin" : "umax") : (b5 ? "smin" : "smax");
                    if (b1110 & 2) {
                        if ((dst & 3) >= 2 || (dst & ~3) + 3 > 31) mn = NULL;
                        else {
                            snprintf(db, sizeof db, "{ z%d.%c - z%d.%c }", dst & ~3, psuf, (dst & ~3) + 3, psuf);
                            snprintf(zb, sizeof zb, "{ z%d.%c - z%d.%c }", dst & ~3, psuf, (dst & ~3) + 3, psuf);
                            snprintf(mb, sizeof mb, "z%u.%c", (unsigned)zm, psuf);
                        }
                    } else {
                        snprintf(db, sizeof db, "{ z%d.%c, z%d.%c }", dst & ~1, psuf, (dst & ~1) + 1, psuf);
                        snprintf(zb, sizeof zb, "{ z%d.%c, z%d.%c }", dst & ~1, psuf, (dst & ~1) + 1, psuf);
                        snprintf(mb, sizeof mb, "z%u.%c", (unsigned)zm, psuf);
                    }
                }
            } else if (wf13 == 2) { /* clamp: b1110 bit0 -> sclamp/uclamp, else fclamp (T>=1) / bfclamp (T0); bit1 -> range dest */
                char csuf = (T == 0 && !(b1110 & 1)) ? 'h' : psuf;
                if (!(b1110 & 1) && (dst & 1)) mn = NULL;
                else if ((b1110 & 2) && (b1110 & 1) && ((dst & 3) >= 2 || (dst & ~3) + 3 > 31)) mn = NULL;
                else if ((b1110 & 2) && !(b1110 & 1) && (dst & 3)) mn = NULL;
                else {
                    mn = (b1110 & 1) ? ((dst & 1) ? "uclamp" : "sclamp") : (T == 0 ? "bfclamp" : "fclamp");
                    if (b1110 & 2) snprintf(db, sizeof db, "{ z%d.%c - z%d.%c }", dst & ~3, csuf, (dst & ~3) + 3, csuf);
                    else snprintf(db, sizeof db, "{ z%d.%c, z%d.%c }", dst & ~1, csuf, (dst & ~1) + 1, csuf);
                    snprintf(zb, sizeof zb, "z%u.%c", (unsigned)zn, csuf);
                    snprintf(mb, sizeof mb, "z%d.%c", (M == 3 ? 16 : 0) + zm, csuf);
                }
            }
            goto print_c1;
        }
        if (T == 0 && M == 1 && b12 && !((w >> 15) & 1u)) { /* fmla/fmls/bfmla/bfmls FP16 lane to ZA; zn odd selects bf forms */
            mn = (zn & 1) ? ((sub43 & 2) ? "bfmls" : "bfmla") : ((sub43 & 2) ? "fmls" : "fmla");
            snprintf(zb, sizeof zb, "{ z%u.h, z%u.h }", (unsigned)(zn & ~1), (unsigned)((zn & ~1) + 1));
            snprintf(mb, sizeof mb, "z%u.h[%u]", (unsigned)zm, (unsigned)((b1110 << 1) | (sub43 & 1)));
            snprintf(db, sizeof db, "za.h[w%d, %u, vgx2]", wf, w & 7u);
            goto print_c1;
        }
        if (T == 0 && M == 1 && ((w >> 15) & 1u) && b12 && (sub43 < 2 || (zn & 1)) && !(zn & 2)) { /* fdot/fmla/bfmla FP16 quad-lane to ZA; .h forms */
            if ((sub43 == 0 || (zn & 1)) && (zn & ~3) + 3 <= 31 && (zn & 3) != 2) {
                mn = (zn & 1) ? ((sub43 & 2) ? "bfmls" : "bfmla") : "fmla";
                snprintf(zb, sizeof zb, "{ z%u.h - z%u.h }", (unsigned)(zn & ~3), (unsigned)((zn & ~3) + 3));
                snprintf(mb, sizeof mb, "z%u.h[%u]", (unsigned)zm, (unsigned)((b1110 << 1) | (sub43 & 1)));
            } else {
                mn = "fdot";
                snprintf(zb, sizeof zb, "{ z%u.b - z%u.b }", (unsigned)(zn & ~3), (unsigned)((zn & ~3) + 3));
                snprintf(mb, sizeof mb, "z%u.b[%u]", (unsigned)zm, (unsigned)((b1110 << 1) | (sub43 & 1)));
            }
            snprintf(db, sizeof db, "za.h[w%d, %u, vgx4]", wf, w & 7u);
            goto print_c1;
        }
        if (T == 1 && M == 1 && !b12) { /* fdot/fvdot slice to ZA (T1M1, !b12) */
            if ((w >> 15) & 1u) {
                if (sub43 == 3 || (zn & 2)) mn = NULL;
                else {
                    char suf = sub43 == 1 ? 'b' : 's';
                    mn = sub43 == 0 ? "fmla" : sub43 == 2 ? "fmls" : (zn & 1) ? "usvdot" : "fdot";
                    snprintf(zb, sizeof zb, "{ z%u.%c - z%u.%c }", (unsigned)(zn & ~3), suf, (unsigned)((zn & ~3) + 3), suf);
                    snprintf(mb, sizeof mb, "z%u.%c[%u]", (unsigned)zm, suf, (unsigned)b1110);
                    snprintf(db, sizeof db, "za.s[w%d, %u, vgx4]", wf, w & 7u);
                }
            } else {
                if (sub43 == 1 && (zn & 1)) mn = NULL;
                else {
                    char suf;
                    if (sub43 == 0) { mn = (zn & 1) ? "svdot" : "fmla"; suf = (zn & 1) ? 'h' : 's'; }
                    else if (sub43 == 1) { mn = "fvdot"; suf = 'h'; }
                    else if (sub43 == 2) { mn = (zn & 1) ? "uvdot" : "fmls"; suf = (zn & 1) ? 'h' : 's'; }
                    else { mn = (zn & 1) ? "fdot" : "bfvdot"; suf = (zn & 1) ? 'b' : 'h'; }
                    snprintf(zb, sizeof zb, "{ z%u.%c, z%u.%c }", (unsigned)(zn & ~1), suf, (unsigned)((zn & ~1) + 1), suf);
                    snprintf(mb, sizeof mb, "z%u.%c[%u]", (unsigned)zm, suf, (unsigned)b1110);
                    snprintf(db, sizeof db, "za.s[w%d, %u, vgx2]", wf, w & 7u);
                }
            }
            goto print_c1;
        }
        if (T == 0 && M == 1 && !b12) { /* smlall-family slice to ZA (T0M1, !b12) */
            static const char *const IT0[8] = {"smlall", "usmlall", "smlsll", NULL, "umlall", "sumlall", "umlsll", NULL};
            unsigned lo4 = (w & 3u) * 4u;
            unsigned lane = (unsigned)((b1110 << 2) | ((w >> 1) & 3u));
            mn = IT0[(sub43 << 1) | (zn & 1)];
            if ((w >> 15) & 1u) {
                if (zn == 31) mn = NULL;
                else if (zn == 30 && sub43 == 0) mn = "fmlall";
                snprintf(zb, sizeof zb, "{ z%u.b - z%u.b }", (unsigned)(zn & ~3), (unsigned)((zn & ~3) + 3));
                snprintf(db, sizeof db, "za.s[w%d, 0x%x:0x%x, vgx4]", wf, lo4, lo4 + 3u);
            } else {
                snprintf(zb, sizeof zb, "{ z%u.b, z%u.b }", (unsigned)(zn & ~1), (unsigned)((zn & ~1) + 1));
                snprintf(db, sizeof db, "za.s[w%d, 0x%x:0x%x, vgx2]", wf, lo4, lo4 + 3u);
            }
            snprintf(mb, sizeof mb, "z%u.b[%u]", (unsigned)zm, lane);
            goto print_c1;
        }
        if (M == 0 && ((T == 1 && sub43 == 0 && !(w & 4u)) || (T == 2 && !b12 && !(w & 4u)) || (T == 3 && !b12 && sub43 < 2))) { /* M0 lane long to ZA */
            static const char *const IT2[4] = {"smlall", "smlsll", "umlall", "umlsll"};
            unsigned lo4 = (w & 3u) * 4u;
            if (T == 1) {
                mn = "fmlall";
                snprintf(db, sizeof db, "za.s[w%d, 0x%x:0x%x]", wf, lo4, lo4 + 3u);
                snprintf(zb, sizeof zb, "z%u.b", (unsigned)zn);
                snprintf(mb, sizeof mb, "z%u.b[%u]", (unsigned)zm, (unsigned)(b1110 | (b12 << 2) | (((w >> 15) & 1u) << 3)));
            } else if (T == 2) {
                mn = IT2[sub43];
                snprintf(db, sizeof db, "za.d[w%d, 0x%x:0x%x]", wf, lo4, lo4 + 3u);
                snprintf(zb, sizeof zb, "z%u.h", (unsigned)zn);
                snprintf(mb, sizeof mb, "z%u.h[%u]", (unsigned)zm, (unsigned)(b1110 | (((w >> 15) & 1u) << 2)));
            } else {
                unsigned lo2 = (w & 7u) * 2u;
                mn = "fmlal";
                snprintf(db, sizeof db, "za.h[w%d, 0x%x:0x%x]", wf, lo2, lo2 + 1u);
                snprintf(zb, sizeof zb, "z%u.b", (unsigned)zn);
                snprintf(mb, sizeof mb, "z%u.b[%u]", (unsigned)zm, (unsigned)((b1110 << 1) | (((w >> 15) & 1u) << 3) | (sub43 & 1)));
            }
            goto print_c1;
        }
        if ((T == 1 || T == 3) && M >= 2 && !b12 && !((w >> 15) & 1u) && b1110 <= 1 && ((b1110 == 0 && (w & 6u) == 0) || (b1110 == 1 && T == 1 && M == 2 && !(w & 4u)))) { /* smlall-family single/vector to ZA */
            static const char *const IT3[4] = {"smlall", "smlsll", "umlall", "umlsll"};
            int zb16 = (M == 3) ? 16 : 0;
            unsigned lo4 = (w & 3u) * 4u;
            mn = IT3[sub43];
            if (T == 3 && (zm & 1) && b1110 == 0) { /* range4 lists */
                int zbase = zb16 + (zm & ~1);
                if ((zn & 3) || zn + 3 > 31 || (zbase & 3)) mn = NULL;
                snprintf(db, sizeof db, "za.d[w%d, 0x%x:0x%x, vgx4]", wf, lo4, lo4 + 3u);
                snprintf(zb, sizeof zb, "{ z%u.h - z%u.h }", (unsigned)(zn & ~3), (unsigned)((zn & ~3) + 3));
                snprintf(mb, sizeof mb, "{ z%d.h - z%d.h }", zbase, zbase + 3);
            } else {
            if (b1110 == 0) {
                snprintf(db, sizeof db, "za.d[w%d, 0x%x:0x%x, vgx%c]", wf, lo4, lo4 + 3u, (M == 2 || T == 3) ? '2' : '4');
                if (M == 2 || T == 3) snprintf(zb, sizeof zb, "{ z%u.h, z%u.h }", (unsigned)zn, (unsigned)((zn + 1) & 31));
                else if (zn + 3 <= 31) snprintf(zb, sizeof zb, "{ z%u.h - z%u.h }", (unsigned)zn, (unsigned)(zn + 3));
                else snprintf(zb, sizeof zb, "{ z%u.h, z%u.h, z%u.h, z%u.h }", (unsigned)zn, (unsigned)((zn + 1) & 31), (unsigned)((zn + 2) & 31), (unsigned)((zn + 3) & 31));
            } else {
                snprintf(db, sizeof db, "za.d[w%d, 0x%x:0x%x]", wf, lo4, lo4 + 3u);
                snprintf(zb, sizeof zb, "z%u.h", (unsigned)zn);
            }
            if (T == 1) snprintf(mb, sizeof mb, "z%u.h", (unsigned)zm);
            else snprintf(mb, sizeof mb, "{ z%u.h, z%u.h }", (unsigned)(zb16 + (zm & ~1)), (unsigned)((zb16 + (zm & ~1) + 1) & 31));
            }
            goto print_c1;
        }
        if (T == 2 && M == 1 && !b12) { /* smlall/fmlall lane to ZA (T2M1) */
            static const char *const IT2B[4] = {"smlall", "smlsll", "umlall", "umlsll"};
            unsigned lo4 = (w & 1u) * 4u;
            unsigned lane = (unsigned)((b1110 << 2) | ((w >> 1) & 3u));
            if (zn & 1) { /* fmlall za.s .b form, all b1110, sub0 only */
                if (!((w >> 15) & 1u)) {
                    mn = sub43 == 0 ? "fmlall" : NULL;
                    snprintf(db, sizeof db, "za.s[w%d, 0x%x:0x%x, vgx2]", wf, lo4, lo4 + 3u);
                    snprintf(zb, sizeof zb, "{ z%u.b, z%u.b }", (unsigned)(zn & ~1), (unsigned)((zn & ~1) + 1));
                    snprintf(mb, sizeof mb, "z%u.b[%u]", (unsigned)zm, lane);
                    goto print_c1;
                }
            } else if (((w >> 15) & 1u)) { /* range4 dest form (zn%4==0) */
                mn = IT2B[sub43];
                if ((zn & 3) || b1110 > 1) mn = NULL;
                snprintf(db, sizeof db, "za.d[w%d, 0x%x:0x%x, vgx4]", wf, lo4, lo4 + 3u);
                snprintf(zb, sizeof zb, "{ z%u.h - z%u.h }", (unsigned)zn, (unsigned)(zn + 3));
                snprintf(mb, sizeof mb, "z%u.h[%u]", (unsigned)zm, lane);
                goto print_c1;
            } else if (!((w >> 11) & 1u) && b1110 <= 1) {
                mn = IT2B[sub43];
                snprintf(db, sizeof db, "za.d[w%d, 0x%x:0x%x, vgx2]", wf, lo4, lo4 + 3u);
                snprintf(zb, sizeof zb, "{ z%u.h, z%u.h }", (unsigned)zn, (unsigned)((zn + 1) & 31));
                snprintf(mb, sizeof mb, "z%u.h[%u]", (unsigned)zm, lane);
                goto print_c1;
            }
        }
        if (T == 3 && M == 1 && !b12 && ((w >> 15) & 1u) && !(zn & 3) && ((sub43 & 1) || b1110 <= 1)) { /* fmla/fmls/sdot/udot + svdot/uvdot range lane (T3M1, b15) */
            char suf31 = (sub43 & 1) ? 'h' : 'd';
            mn = sub43 == 0 ? "fmla" : sub43 == 2 ? "fmls" : sub43 == 1 ? (b1110 >= 2 ? "svdot" : "sdot") : (b1110 >= 2 ? "uvdot" : "udot");
            snprintf(db, sizeof db, "za.d[w%d, %u, vgx4]", wf, w & 7u);
            snprintf(zb, sizeof zb, "{ z%u.%c - z%u.%c }", (unsigned)(zn & ~3), suf31, (unsigned)((zn & ~3) + 3), suf31);
            snprintf(mb, sizeof mb, "z%u.%c[%u]", (unsigned)zm, suf31, (unsigned)((sub43 & 1) ? (b1110 & 1) : b1110));
            goto print_c1;
        }
        if (T == 3 && M == 1 && !b12 && !((w >> 15) & 1u)) { /* fmla/sdot/fdot lane to ZA (T3M1) */
            if (zn & 1) { /* fdot za.h .b form, sub<2, lane=(b1110<<1)|(sub43&1) */
                if (sub43 < 2) {
                    mn = "fdot";
                    snprintf(db, sizeof db, "za.h[w%d, %u, vgx2]", wf, w & 7u);
                    snprintf(zb, sizeof zb, "{ z%u.b, z%u.b }", (unsigned)(zn & ~1), (unsigned)((zn & ~1) + 1));
                    snprintf(mb, sizeof mb, "z%u.b[%u]", (unsigned)zm, (unsigned)((b1110 << 1) | (sub43 & 1)));
                }
                goto print_c1;
            }
            if (!((w >> 11) & 1u) && b1110 <= 1) {
                static const char *const AZ13B[4] = {"fmla", "sdot", "fmls", "udot"};
                char suf31 = (sub43 & 1) ? 'h' : 'd';
                mn = AZ13B[sub43];
                snprintf(db, sizeof db, "za.d[w%d, %u, vgx2]", wf, w & 7u);
                snprintf(zb, sizeof zb, "{ z%u.%c, z%u.%c }", (unsigned)zn, suf31, (unsigned)((zn + 1) & 31), suf31);
                snprintf(mb, sizeof mb, "z%u.%c[%u]", (unsigned)zm, suf31, (unsigned)b1110);
                goto print_c1;
            }
        }
        if (T == 0) {
            int sub = (int)((w >> 2) & 7u);
            unsigned lo = (w & 3u) * 4u;
            mn = IT[sub];
            if (M == 0) {
                snprintf(zb, sizeof zb, "z%u.b", (unsigned)zn);
                snprintf(mb, sizeof mb, "z%u.b[%u]", (unsigned)zm, ((w >> 10) & 7u) | (((w >> 15) & 1u) << 3));
                snprintf(db, sizeof db, "za.s[w%d, 0x%x:0x%x]", wf, lo, lo + 3);
            } else if (M == 1) {
                int odd = zn & 1, op43 = (int)((w >> 3) & 3u);
                static const char *const EVEN[4] = {"smlall", "smlsll", "umlall", "umlsll"};
                static const char *const ODD[4] = {"usmlall", NULL, "sumlall", NULL};
                unsigned lo1 = (w & 1u) * 4u; /* M1: bit0 = slice-group, bit1 = lane bit0 */
                mn = odd ? ODD[op43] : EVEN[op43];
                if (!odd && (zn & 2) && ((w >> 15) & 1u)) mn = op43 == 0 ? "fmlall" : NULL;
                if ((w >> 12) & 1u) mn = NULL;
                if (!((w >> 15) & 1u)) {
                    snprintf(zb, sizeof zb, "{ z%u.b, z%u.b }", (unsigned)(zn & ~1), (unsigned)((zn & ~1) + 1));
                    snprintf(db, sizeof db, "za.s[w%d, 0x%x:0x%x, vgx2]", wf, lo1, lo1 + 3);
                } else {
                    if ((zn & 3) == 3) mn = NULL;
                    snprintf(zb, sizeof zb, "{ z%u.b - z%u.b }", (unsigned)(zn & ~3), (unsigned)((zn & ~3) + 3));
                    snprintf(db, sizeof db, "za.s[w%d, 0x%x:0x%x, vgx4]", wf, lo1, lo1 + 3);
                }
                snprintf(mb, sizeof mb, "z%u.b[%u]", (unsigned)zm, (((w >> 10) & 3u) << 2) | (((w >> 2) & 1u) << 1) | ((w >> 1) & 1u));
            } else if (M == 2) {
                unsigned lo2 = (w & 1u) * 4u; /* M2/M3: bit0 = slice-group, bit1 must be 0 */
                if (b1110 == 1 && !(w & 4u) && !((w >> 12) & 1u) && !((w >> 15) & 1u)) { /* fmlall singles */
                    mn = "fmlall";
                    snprintf(zb, sizeof zb, "z%u.b", (unsigned)zn);
                    snprintf(mb, sizeof mb, "z%u.b", (unsigned)zm);
                    snprintf(db, sizeof db, "za.s[w%d, 0x%x:0x%x]", wf, (w & 3u) * 4u, (w & 3u) * 4u + 3u);
                } else {
                    if (!((w >> 10) & 3u) && !((w >> 12) & 1u) && !((w >> 15) & 1u)) { static const char *const IT16[16] = { "smlall","smlsll","umlall","umlsll","fmlall",NULL,NULL,NULL,"usmlall",NULL,"sumlall",NULL,NULL,NULL,NULL,NULL }; mn = IT16[(((w >> 1) & 3u) << 2) | (unsigned)sub43]; }
                    else if (((w >> 1) & 1u) || ((w >> 12) & 1u) || ((w >> 15) & 1u) || ((w >> 10) & 3u)) mn = NULL;
                    snprintf(zb, sizeof zb, "{ z%u.b, z%u.b }", (unsigned)zn, (unsigned)((zn + 1) & 31));
                    snprintf(mb, sizeof mb, "z%u.b", (unsigned)zm);
                    snprintf(db, sizeof db, "za.s[w%d, 0x%x:0x%x, vgx2]", wf, lo2, lo2 + 3);
                }
            } else {
                int i;
                unsigned lo2 = (w & 1u) * 4u;
                if (b1110 == 1 && !(w & 4u) && !((w >> 12) & 1u) && !((w >> 15) & 1u)) { /* fmlall singles */
                    mn = "fmlall";
                    snprintf(zb, sizeof zb, "z%u.b", (unsigned)zn);
                    snprintf(mb, sizeof mb, "z%u.b", (unsigned)zm);
                    snprintf(db, sizeof db, "za.s[w%d, 0x%x:0x%x]", wf, (w & 3u) * 4u, (w & 3u) * 4u + 3u);
                } else if (b1110 == 3 && sub43 == 0 && !((w >> 12) & 1u) && !((w >> 15) & 1u)) { /* fmlal singles (T0M3) */
                    mn = "fmlal";
                    snprintf(zb, sizeof zb, "z%u.b", (unsigned)zn);
                    snprintf(mb, sizeof mb, "z%u.b", (unsigned)zm);
                    snprintf(db, sizeof db, "za.h[w%d, 0x%x:0x%x]", wf, (w & 7u) * 2u, (w & 7u) * 2u + 1u);
                } else {
                if (!((w >> 10) & 3u) && !((w >> 12) & 1u) && !((w >> 15) & 1u)) { static const char *const IT16[16] = { "smlall","smlsll","umlall","umlsll","fmlall",NULL,NULL,NULL,"usmlall",NULL,"sumlall",NULL,NULL,NULL,NULL,NULL }; mn = IT16[(((w >> 1) & 3u) << 2) | (unsigned)sub43]; }
                else if (((w >> 1) & 1u) || ((w >> 12) & 1u) || ((w >> 15) & 1u) || ((w >> 10) & 3u)) mn = NULL;
                if (zn + 3 <= 31) snprintf(zb, sizeof zb, "{ z%u.b - z%u.b }", (unsigned)zn, (unsigned)(zn + 3));
                else {
                    zb[0] = '\0';
                    for (i = 0; i < 4; i++) { char t[16]; snprintf(t, sizeof t, "%s z%u.b", i ? "," : "{", (unsigned)((zn + i) & 31)); strncat(zb, t, sizeof zb - strlen(zb) - 1); }
                    strncat(zb, " }", sizeof zb - strlen(zb) - 1);
                }
                snprintf(mb, sizeof mb, "z%u.b", (unsigned)zm);
                snprintf(db, sizeof db, "za.s[w%d, 0x%x:0x%x, vgx4]", wf, lo2, lo2 + 3);
                }
            }
        } else if (T == 2) {
            int range = zm & 1, zbase = (M == 3 ? 16 : 0) + (zm & ~1);
            unsigned lo = (w & 1u) * 4u;
            mn = IT[(w >> 2) & 7u];
            if (M < 2) mn = NULL;
            if (((w >> 1) & 1u) || ((w >> 12) & 1u) || ((w >> 15) & 1u) || ((w >> 10) & 3u) || ((w >> 2) & 7u) == 5u) mn = NULL;
            else if (range) {
                int fmlall_odd = (zn & 1) && (((w >> 2) & 7u) == 0);
                if (fmlall_odd) mn = "fmlall";
                if ((zbase & 3) || zbase + 3 > 31 || (!fmlall_odd && ((zn & 3) || zn + 3 > 31)) || (fmlall_odd && (zn & ~3) + 3 > 31)) mn = NULL;
                if (fmlall_odd) snprintf(zb, sizeof zb, "{ z%u.b - z%u.b }", (unsigned)(zn & ~3), (unsigned)((zn & ~3) + 3));
                else snprintf(zb, sizeof zb, "{ z%u.b - z%u.b }", (unsigned)zn, (unsigned)(zn + 3));
                snprintf(mb, sizeof mb, "{ z%d.b - z%d.b }", zbase, zbase + 3);
                snprintf(db, sizeof db, "za.s[w%d, 0x%x:0x%x, vgx4]", wf, lo, lo + 3);
            } else {
                int fmlall_odd = (zn & 1) && (((w >> 2) & 7u) == 0);
                if (fmlall_odd) mn = "fmlall";
                if (zbase + 1 > 31 || (zn + 1 > 31 && !fmlall_odd) || ((zn & 1) && !fmlall_odd)) mn = NULL;
                if (fmlall_odd) snprintf(zb, sizeof zb, "{ z%u.b, z%u.b }", (unsigned)(zn & ~1), (unsigned)((zn & ~1) + 1));
                else snprintf(zb, sizeof zb, "{ z%u.b, z%u.b }", (unsigned)zn, (unsigned)(zn + 1));
                snprintf(mb, sizeof mb, "{ z%d.b, z%d.b }", zbase, zbase + 1);
                snprintf(db, sizeof db, "za.s[w%d, 0x%x:0x%x, vgx2]", wf, lo, lo + 3);
            }
        } else if (T == 1) {
            if (M != 1) mn = NULL;
            else {
                int odd = zn & 1, b12 = (int)((w >> 12) & 1u), op = (int)((w >> 3) & 3u), v4 = (int)((w >> 15) & 1u);
                char suf = 'h';
                if (!b12 && !odd) { mn = op == 0 ? "fmla" : op == 1 ? "fvdot" : op == 2 ? "fmls" : "bfvdot"; suf = (op == 1 || op == 3) ? 'h' : 's'; if (v4 && (op & 1)) mn = NULL; }
                else if (!b12 && odd) { if (!v4 && op == 3) { mn = "fdot"; suf = 'b'; } else if (!v4 && op == 1) mn = NULL; else { mn = op == 0 ? "svdot" : op == 1 ? "usvdot" : op == 2 ? "uvdot" : "suvdot"; suf = v4 ? 'b' : 'h'; } }
                else if (b12 && !odd) { mn = op == 0 ? "sdot" : op == 1 ? "fdot" : op == 2 ? "udot" : "bfdot"; suf = 'h'; }
                else { mn = op == 0 ? "sdot" : op == 1 ? "usdot" : op == 2 ? "udot" : "sudot"; suf = 'b'; }
                if (v4) {
                    if ((zn & 3) >= 2) mn = NULL;
                    snprintf(zb, sizeof zb, "{ z%u.%c - z%u.%c }", (unsigned)(zn & ~3), suf, (unsigned)((zn & ~3) + 3), suf);
                } else snprintf(zb, sizeof zb, "{ z%u.%c, z%u.%c }", (unsigned)(zn & ~1), suf, (unsigned)((zn & ~1) + 1), suf);
                snprintf(mb, sizeof mb, "z%u.%c[%u]", (unsigned)zm, suf, (w >> 10) & 3u);
                snprintf(db, sizeof db, "za.s[w%d, %u, vgx%c]", wf, w & 7u, v4 ? '4' : '2');
            }
        }
    print_c1:
        if (!mn) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
        snprintf(o->operands, sizeof o->operands, "%s, %s, %s", db, zb, mb);
        set_text(o); return 4;
    }
    if (((w >> 24) & 0xFEu) == 0xE0u) { /* SME ZA tile ld/st + ldr/str za-slice */
        int top1 = (int)((w >> 24) & 1u), size = (int)((w >> 22) & 3u), store = (int)((w >> 21) & 1u);
        int imm4 = (int)(w & 15u), tile, slice, sh;
        char zb[40], pb[8], nb[16], rb[16];
        if ((w >> 4) & 1u) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        arm_reg(nb, sizeof nb, 1, (w >> 5) & 31u, 1);
        if (top1 && size == 0) { /* ldr/str za[w, imm], [Rn]; zt0 form when Rm=31,bit15=1 */
            if (((w >> 16) & 31u) == 31u && ((w >> 15) & 1u) && ((w >> 10) & 31u) == 0u && imm4 == 0) {
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", store ? "str" : "ldr");
                snprintf(o->operands, sizeof o->operands, "zt0, [%s]", nb);
                set_text(o); return 4;
            }
            if (((w >> 16) & 31u) || ((w >> 10) & 7u) || ((w >> 15) & 1u)) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", store ? "str" : "ldr");
            if (imm4) { char ib[16]; fmt_arm_simm(ib, sizeof ib, imm4); snprintf(o->operands, sizeof o->operands, "za[w%u, %u], [%s, %s, mul vl]", 12u + ((w >> 13) & 3u), (unsigned)imm4, nb, ib); }
            else snprintf(o->operands, sizeof o->operands, "za[w%u, 0], [%s]", 12u + ((w >> 13) & 3u), nb);
            set_text(o); return 4;
        }
        if (top1 && size != 3) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        if (top1) { tile = imm4; slice = 0; sh = 4; } /* .q: tile = imm4 */
        else { int sb = 4 - size; tile = imm4 >> sb; slice = imm4 & ((1 << sb) - 1); sh = size; }
        snprintf(zb, sizeof zb, "{za%d%c.%c[w%u, %d]}", tile, ((w >> 15) & 1u) ? 'v' : 'h', top1 ? 'q' : "bhsd"[size], 12u + ((w >> 13) & 3u), slice);
        arm_preg(pb, sizeof pb, (w >> 10) & 7u);
        arm_reg(rb, sizeof rb, 1, (w >> 16) & 31u, 0);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s1%c", store ? "st" : "ld", top1 ? 'q' : "bhwd"[size]);
        if (((w >> 16) & 31u) == 31u) snprintf(o->operands, sizeof o->operands, "%s, %s%s, [%s]", zb, pb, store ? "" : "/z", nb);
        else if (sh) snprintf(o->operands, sizeof o->operands, "%s, %s%s, [%s, %s, lsl #%d]", zb, pb, store ? "" : "/z", nb, rb, sh);
        else snprintf(o->operands, sizeof o->operands, "%s, %s%s, [%s, %s]", zb, pb, store ? "" : "/z", nb, rb);
        set_text(o); return 4;
    }
    if ((((w >> 24) & 0xFFu) == 0xA0u || ((w >> 24) & 0xFFu) == 0xA1u) && ((w >> 23) & 1u) == 0u) { /* SVE ld/st multi-reg register lists */
        int top24 = (w >> 24) & 1, store = (w >> 21) & 1, immform = (w >> 22) & 1;
        int four = (w >> 15) & 1, size = (w >> 13) & 3, rd = (int)(w & 31u);
        int nt, base, step, nreg = four ? 4 : 2, i;
        char lbuf[64], rb[40], pb[8], nb[16];
        static const char *const SZL2 = "bhwd";
        if (!top24) { /* consecutive list; NT flag in Rd bit0 */
            nt = rd & 1;
            if (four && ((rd >> 1) & 1)) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            base = four ? (rd & ~3) : (rd & ~1);
            step = 1;
        } else { /* strided list; NT flag in Rd bit3 */
            nt = (rd >> 3) & 1;
            base = rd & ~8;
            step = four ? 4 : 8;
            if (four && ((base >> 2) & 1)) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        }
        if (immform && ((w >> 20) & 1u)) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        lbuf[0] = '\0';
        if (!top24 && four) snprintf(lbuf, sizeof lbuf, "{ z%u.%c - z%u.%c }", (unsigned)base, "bhsd"[size], (unsigned)(base + 3), "bhsd"[size]);
        else {
            for (i = 0; i < nreg; i++) {
                char t[16];
                snprintf(t, sizeof t, "%s z%u.%c", i ? "," : "{", (unsigned)(base + i * step), "bhsd"[size]);
                strncat(lbuf, t, sizeof lbuf - strlen(lbuf) - 1);
            }
            strncat(lbuf, " }", sizeof lbuf - strlen(lbuf) - 1);
        }
        snprintf(pb, sizeof pb, "pn%u", 8u + ((w >> 10) & 7u));
        arm_reg(nb, sizeof nb, 1, (w >> 5) & 31u, 1);
        if (immform) {
            int64_t iv = sext((w >> 16) & 15u, 4) * nreg;
            char ib[16];
            fmt_arm_simm(ib, sizeof ib, iv);
            if (iv) snprintf(rb, sizeof rb, "[%s, %s, mul vl]", nb, ib);
            else snprintf(rb, sizeof rb, "[%s]", nb);
        } else {
            arm_reg(rb, sizeof rb, 1, (w >> 16) & 31u, 0);
            if (size) { char tb[32]; snprintf(tb, sizeof tb, "[%s, %s, lsl #%d]", nb, rb, size); snprintf(rb, sizeof rb, "%s", tb); }
            else { char tb[32]; snprintf(tb, sizeof tb, "[%s, %s]", nb, rb); snprintf(rb, sizeof rb, "%s", tb); }
        }
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s%s1%c", store ? "st" : "ld", nt ? "nt" : "", SZL2[size]);
        if (store) snprintf(o->operands, sizeof o->operands, "%s, %s, %s", lbuf, pb, rb);
        else snprintf(o->operands, sizeof o->operands, "%s, %s/z, %s", lbuf, pb, rb);
        set_text(o); return 4;
    }
    if (((w >> 24) & 0xBEu) == 0xA4u) { /* SVE contiguous ld/st */
        int store = (w >> 30) & 1;
        int dtype4 = (w >> 21) & 15;
        int dtype = (w >> 23) & 3;          /* 0=b,1=h,2=w,3=d */
        int subop = dtype4 & 3;             /* bits22-21 */
        int opA = (w >> 13) & 7;
        int bit20 = (w >> 20) & 1;
        int rmf = (w >> 16) & 31;
        int pg = (w >> 10) & 7;
        int64_t imm4 = sext((w >> 16) & 15u, 4);
        const char *mn = NULL;
        int esz = dtype, nreg = 1, mode = 0, lesz = -1; /* mode: 0=imm,1=strided,2=ff-plain */
        char lbuf[64], lb[16], pb[8], nb[16], rb[16];
        static const char *const SZL = "bhwd";
        if (!store) {
            if (opA == 5) { /* ld1 / ld1r-sext / ldnf1 immediate */
                mode = 0;
                if (!bit20) {
                    switch (dtype4) {
                    case 0x0: mn = "ld1b"; esz = 0; break;
                    case 0x1: mn = "ld1b"; esz = 1; break;
                    case 0x2: mn = "ld1b"; esz = 2; break;
                    case 0x3: mn = "ld1b"; esz = 3; break;
                    case 0x4: mn = "ld1sw"; esz = 3; break;
                    case 0x5: mn = "ld1h"; esz = 1; break;
                    case 0x6: mn = "ld1h"; esz = 2; break;
                    case 0x7: mn = "ld1h"; esz = 3; break;
                    case 0x8: mn = "ld1sh"; esz = 3; break;
                    case 0x9: mn = "ld1sh"; esz = 2; break;
                    case 0xA: mn = "ld1w"; esz = 2; break;
                    case 0xB: mn = "ld1w"; esz = 3; break;
                    case 0xC: mn = "ld1sb"; esz = 3; break;
                    case 0xD: mn = "ld1sb"; esz = 2; break;
                    case 0xE: mn = "ld1sb"; esz = 1; break;
                    case 0xF: mn = "ld1d"; esz = 3; break;
                    default: break;
                    }
                } else {
                    switch (dtype4) {
                    case 0x0: mn = "ldnf1b"; esz = 0; break;
                    case 0x1: mn = "ldnf1b"; esz = 1; break;
                    case 0x2: mn = "ldnf1b"; esz = 2; break;
                    case 0x3: mn = "ldnf1b"; esz = 3; break;
                    case 0x4: mn = "ldnf1sw"; esz = 3; break;
                    case 0x5: mn = "ldnf1h"; esz = 1; break;
                    case 0x6: mn = "ldnf1h"; esz = 2; break;
                    case 0x7: mn = "ldnf1h"; esz = 3; break;
                    case 0x8: mn = "ldnf1sh"; esz = 3; break;
                    case 0x9: mn = "ldnf1sh"; esz = 2; break;
                    case 0xA: mn = "ldnf1w"; esz = 2; break;
                    case 0xB: mn = "ldnf1w"; esz = 3; break;
                    case 0xC: mn = "ldnf1sb"; esz = 3; break;
                    case 0xD: mn = "ldnf1sb"; esz = 2; break;
                    case 0xE: mn = "ldnf1sb"; esz = 1; break;
                    case 0xF: mn = "ldnf1d"; esz = 3; break;
                    default: break;
                    }
                }
            } else if (opA == 7) { /* ldnt1 / ld2 / ld3 / ld4 immediate */
                mode = 0;
                if (!bit20) {
                    nreg = subop + 1;
                    esz = dtype;
                    snprintf(lb, sizeof lb, "%s%c", subop == 0 ? "ldnt1" : subop == 1 ? "ld2" : subop == 2 ? "ld3" : "ld4", SZL[dtype]);
                    mn = lb;
                } else if (dtype4 == 4 || dtype4 == 8 || dtype4 == 12) { /* ld2q/ld3q/ld4q immediate */
                    mode = 14;
                    nreg = (dtype4 >> 2) + 1;
                    esz = 4;
                    mn = dtype4 == 4 ? "ld2q" : dtype4 == 8 ? "ld3q" : "ld4q";
                }
            } else if (opA == 2) { /* ld1 single strided */
                mode = 1;
                if (rmf == 31) { mn = NULL; }
                else switch (dtype4) {
                case 0x0: mn = "ld1b"; esz = 0; lesz = 0; break;
                case 0x1: mn = "ld1b"; esz = 1; lesz = 0; break;
                case 0x2: mn = "ld1b"; esz = 2; lesz = 0; break;
                case 0x3: mn = "ld1b"; esz = 3; lesz = 0; break;
                case 0x4: mn = "ld1sw"; esz = 3; lesz = 2; break;
                case 0x5: mn = "ld1h"; esz = 1; lesz = 1; break;
                case 0x6: mn = "ld1h"; esz = 2; lesz = 1; break;
                case 0x7: mn = "ld1h"; esz = 3; lesz = 1; break;
                case 0x8: mn = "ld1sh"; esz = 3; lesz = 1; break;
                case 0x9: mn = "ld1sh"; esz = 2; lesz = 1; break;
                case 0xA: mn = "ld1w"; esz = 2; lesz = 2; break;
                case 0xB: mn = "ld1w"; esz = 3; lesz = 2; break;
                case 0xC: mn = "ld1sb"; esz = 3; lesz = 0; break;
                case 0xD: mn = "ld1sb"; esz = 2; lesz = 0; break;
                case 0xE: mn = "ld1sb"; esz = 1; lesz = 0; break;
                case 0xF: mn = "ld1d"; esz = 3; lesz = 3; break;
                default: break;
                }
            } else if (opA == 6) { /* ldnt1/ld2/ld3/ld4 strided */
                mode = 1;
                if (rmf == 31) mn = NULL;
                else {
                    nreg = subop + 1;
                    esz = dtype;
                    snprintf(lb, sizeof lb, "%s%c", subop == 0 ? "ldnt1" : subop == 1 ? "ld2" : subop == 2 ? "ld3" : "ld4", SZL[dtype]);
                    mn = lb;
                }
            } else if (opA == 3) { /* ldff1 strided / plain */
                mode = (rmf == 31) ? 2 : 1;
                switch (dtype4) {
                case 0x0: mn = "ldff1b"; esz = 0; lesz = 0; break;
                case 0x1: mn = "ldff1b"; esz = 1; lesz = 0; break;
                case 0x2: mn = "ldff1b"; esz = 2; lesz = 0; break;
                case 0x3: mn = "ldff1b"; esz = 3; lesz = 0; break;
                case 0x4: mn = "ldff1sw"; esz = 3; lesz = 2; break;
                case 0x5: mn = "ldff1h"; esz = 1; lesz = 1; break;
                case 0x6: mn = "ldff1h"; esz = 2; lesz = 1; break;
                case 0x7: mn = "ldff1h"; esz = 3; lesz = 1; break;
                case 0x8: mn = "ldff1sh"; esz = 3; lesz = 1; break;
                case 0x9: mn = "ldff1sh"; esz = 2; lesz = 1; break;
                case 0xA: mn = "ldff1w"; esz = 2; lesz = 2; break;
                case 0xB: mn = "ldff1w"; esz = 3; lesz = 2; break;
                case 0xC: mn = "ldff1sb"; esz = 3; lesz = 0; break;
                case 0xD: mn = "ldff1sb"; esz = 2; lesz = 0; break;
                case 0xE: mn = "ldff1sb"; esz = 1; lesz = 0; break;
                case 0xF: mn = "ldff1d"; esz = 3; lesz = 3; break;
                default: break;
                }
            } else if (opA == 0) { /* ld1rq scalar-indexed / ld1ro GP-indexed */
                mode = 1;
                if (rmf != 31 && subop == 0) {
                    esz = dtype;
                    snprintf(lb, sizeof lb, "ld1rq%c", SZL[dtype]);
                    mn = lb;
                } else if (rmf != 31 && subop == 1) {
                    esz = dtype;
                    snprintf(lb, sizeof lb, "ld1ro%c", SZL[dtype]);
                    mn = lb;
                }
            } else if (opA == 1) { /* ld1rq immediate / ld1w,ld1d quad immediate / ld1ro immediate */
                if (bit20 && (dtype4 == 8 || dtype4 == 12)) {
                    mode = 14;
                    esz = 4;
                    mn = dtype4 == 8 ? "ld1w" : "ld1d";
                } else if (!bit20 && subop == 1) {
                    mode = 16;
                    esz = dtype;
                    snprintf(lb, sizeof lb, "ld1ro%c", SZL[dtype]);
                    mn = lb;
                } else {
                    mode = 7;
                    if (!bit20 && subop == 0) {
                        esz = dtype;
                        snprintf(lb, sizeof lb, "ld1rq%c", SZL[dtype]);
                        mn = lb;
                    }
                }
            } else if (opA == 4) { /* gather quad, scalar-indexed */
                mode = 1;
                if (rmf != 31) {
                    switch (dtype4) {
                    case 5: mn = "ld2q"; nreg = 2; esz = 4; lesz = 4; break;
                    case 8: mn = "ld1w"; esz = 4; lesz = 2; break;
                    case 9: mn = "ld3q"; nreg = 3; esz = 4; lesz = 4; break;
                    case 12: mn = "ld1d"; esz = 4; lesz = 3; break;
                    case 13: mn = "ld4q"; nreg = 4; esz = 4; lesz = 4; break;
                    default: break;
                    }
                }
            }
        } else {
            if (opA == 0) { /* str (predicate) / quad st2q-st4q */
                if (dtype4 >= 2 && dtype4 <= 7) {
                    nreg = (dtype4 >> 1) + 1;
                    esz = 4;
                    if ((dtype4 & 1) == 0) {
                        if (rmf < 16) { mode = 14; snprintf(lb, sizeof lb, "st%dq", nreg); mn = lb; }
                    } else if (rmf != 31) {
                        mode = 1; lesz = 4;
                        snprintf(lb, sizeof lb, "st%dq", nreg);
                        mn = lb;
                    }
                } else {
                    mode = 5;
                    if ((dtype4 == 12 || dtype4 == 13) && rd <= 15) mn = "str";
                }
            } else if (opA == 1) { /* stnt1 scatter, index first / st1q */
                if (dtype4 == 1) {
                    mode = 15;
                    esz = 4;
                    mn = "st1q";
                } else {
                    mode = 4;
                    if ((subop == 0 || subop == 2) && !(dtype == 3 && subop == 2)) {
                        esz = ((w >> 22) & 1) ? 2 : 3;
                        snprintf(lb, sizeof lb, "stnt1%c", SZL[dtype]);
                        mn = lb;
                    }
                }
            } else if (opA == 4) { /* st1 scatter, uxtw index */
                mode = 6;
                if (!(dtype == 3 && subop >= 2) && !(((w >> 21) & 1) && dtype == 0)) {
                    esz = ((w >> 22) & 1) ? 2 : 3;
                    snprintf(lb, sizeof lb, "st1%c", SZL[dtype]);
                    mn = lb;
                }
            } else if (opA == 5) { /* st1 scatter, plain or index-first immediate */
                if (!((w >> 22) & 1)) {
                    mode = 9;
                    if (!(dtype == 3 && subop == 3) && !(((w >> 21) & 1) && dtype == 0)) {
                        esz = 3;
                        snprintf(lb, sizeof lb, "st1%c", SZL[dtype]);
                        mn = lb;
                    }
                } else {
                    mode = 8;
                    if (!(dtype == 3 && subop == 3)) {
                        esz = ((w >> 21) & 1) ? 2 : 3;
                        snprintf(lb, sizeof lb, "st1%c", SZL[dtype]);
                        mn = lb;
                    }
                }
            } else if (opA == 6) { /* st1 scatter, sxtw index */
                mode = 10;
                if (!(dtype == 3 && subop >= 2) && !(((w >> 21) & 1) && dtype == 0)) {
                    esz = ((w >> 22) & 1) ? 2 : 3;
                    snprintf(lb, sizeof lb, "st1%c", SZL[dtype]);
                    mn = lb;
                }
            }
            if (opA == 7) { /* st1 / stnt1 / st2 / st3 / st4 immediate */
                mode = 0;
                if (!bit20) {
                    if (dtype4 <= 3) { mn = "st1b"; esz = dtype4; }
                    else if (dtype4 >= 5 && dtype4 <= 7) { mn = "st1h"; esz = dtype4 - 4; }
                    else if (dtype4 == 8) { mn = "st1w"; esz = 4; }
                    else if (dtype4 == 10) { mn = "st1w"; esz = 2; }
                    else if (dtype4 == 11) { mn = "st1w"; esz = 3; }
                    else if (dtype4 == 14) { mn = "st1d"; esz = 4; }
                    else if (dtype4 == 15) { mn = "st1d"; esz = 3; }
                } else {
                    nreg = subop + 1;
                    esz = dtype;
                    snprintf(lb, sizeof lb, "%s%c", subop == 0 ? "stnt1" : subop == 1 ? "st2" : subop == 2 ? "st3" : "st4", SZL[dtype]);
                    mn = lb;
                }
            } else if (opA == 2 && (dtype4 == 12 || dtype4 == 13)) { /* str (vector register) */
                mode = 12;
                mn = "str";
            } else if (opA == 2) { /* st1 single strided */
                mode = 1;
                if (rmf == 31) mn = NULL;
                else if (dtype4 <= 3) { mn = "st1b"; esz = dtype4; lesz = 0; }
                else if (dtype4 >= 5 && dtype4 <= 7) { mn = "st1h"; esz = dtype4 - 4; lesz = 1; }
                else if (dtype4 == 8) { mn = "st1w"; esz = 4; lesz = 2; }
                else if (dtype4 == 10) { mn = "st1w"; esz = 2; lesz = 2; }
                else if (dtype4 == 11) { mn = "st1w"; esz = 3; lesz = 2; }
                else if (dtype4 == 14) { mn = "st1d"; esz = 4; lesz = 3; }
                else if (dtype4 == 15) { mn = "st1d"; esz = 3; lesz = 3; }
            } else if (opA == 3) { /* stnt1/st2/st3/st4 strided */
                mode = 1;
                if (rmf == 31) mn = NULL;
                else {
                    nreg = subop + 1;
                    esz = dtype;
                    snprintf(lb, sizeof lb, "%s%c", subop == 0 ? "stnt1" : subop == 1 ? "st2" : subop == 2 ? "st3" : "st4", SZL[dtype]);
                    mn = lb;
                }
            }
        }
        (void)SZL;
        if (!mn) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
        arm_preg(pb, sizeof pb, pg);
        if (!store) snprintf(rb, sizeof rb, "%s/z", pb);
        else snprintf(rb, sizeof rb, "%s", pb);
        if (nreg == 1) {
            if (esz == 4) snprintf(lb, sizeof lb, "z%u.q", (unsigned)rd);
            else arm_zreg(lb, sizeof lb, rd, esz);
            snprintf(lbuf, sizeof lbuf, "{ %s }", lb);
        } else if (nreg == 2) {
            char z1[8], z2[8];
            if (esz == 4) { snprintf(z1, sizeof z1, "z%u.q", (unsigned)rd); snprintf(z2, sizeof z2, "z%u.q", (unsigned)((rd + 1) & 31)); }
            else { arm_zreg(z1, sizeof z1, rd, esz); arm_zreg(z2, sizeof z2, (rd + 1) & 31, esz); }
            snprintf(lbuf, sizeof lbuf, "{ %s, %s }", z1, z2);
        } else {
            char z1[8], z2[8];
            if (rd + nreg - 1 > 31) { /* wrapped list: enumerate modulo 32 */
                size_t lp = 0;
                int i2;
                lp += (size_t)snprintf(lbuf + lp, sizeof lbuf - lp, "{ ");
                for (i2 = 0; i2 < nreg; i2++) {
                    char t[16];
                    if (esz == 4) snprintf(t, sizeof t, "z%u.q", (unsigned)((rd + i2) & 31));
                    else arm_zreg(t, sizeof t, (rd + i2) & 31, esz);
                    lp += (size_t)snprintf(lbuf + lp, sizeof lbuf - lp, "%s%s", i2 ? ", " : "", t);
                }
                (void)snprintf(lbuf + lp, sizeof lbuf - lp, " }");
            } else {
                if (esz == 4) { snprintf(z1, sizeof z1, "z%u.q", (unsigned)rd); snprintf(z2, sizeof z2, "z%u.q", (unsigned)(rd + nreg - 1)); }
                else { arm_zreg(z1, sizeof z1, rd, esz); arm_zreg(z2, sizeof z2, rd + nreg - 1, esz); }
                snprintf(lbuf, sizeof lbuf, "{ %s - %s }", z1, z2);
            }
        }
        arm_reg(nb, sizeof nb, 1, rn, true);
        if (mode == 16) { /* ld1ro immediate */
            char ib[16];
            int64_t immv = sext((uint32_t)(rmf & 15), 4) * 32; /* multiply: left-shifting a negative is UB */
            fmt_arm_simm(ib, sizeof ib, immv);
            if (immv) snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, %s]", lbuf, rb, nb, ib);
            else snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", lbuf, rb, nb);
        } else if (mode == 7) { /* ld1rq immediate */
            char ib[16];
            int64_t immv = sext((uint32_t)(rmf & 15), 4) * 16;
            fmt_arm_simm(ib, sizeof ib, immv);
            if (immv) snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, %s]", lbuf, rb, nb, ib);
            else snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", lbuf, rb, nb);
        } else if (mode == 5) { /* str (predicate) */
            char ib[16];
            uint32_t imm9 = (((w >> 21) & 1u) << 8) | (((uint32_t)rmf) << 3) | ((w >> 10) & 7u);
            int64_t immv = sext(imm9, 9);
            fmt_arm_simm(ib, sizeof ib, immv);
            if (immv) snprintf(o->operands, sizeof o->operands, "p%u, [%s, %s, mul vl]", (unsigned)rd, nb, ib);
            else snprintf(o->operands, sizeof o->operands, "p%u, [%s]", (unsigned)rd, nb);
        } else if (mode == 4) { /* stnt1 scatter, index first */
            char zb[8], xb[8];
            arm_zreg(zb, sizeof zb, rn, esz);
            if (rmf == 31) snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", lbuf, rb, zb);
            else {
                arm_reg(xb, sizeof xb, 1, rmf, false);
                snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, %s]", lbuf, rb, zb, xb);
            }
        } else if (mode == 6 || mode == 10) { /* st1 scatter, uxtw/sxtw index */
            char zb[8];
            arm_zreg(zb, sizeof zb, rmf, esz);
            if (((w >> 21) & 1) && dtype > 0) snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, %s, %s #%d]", lbuf, rb, nb, zb, mode == 6 ? "uxtw" : "sxtw", dtype);
            else snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, %s, %s]", lbuf, rb, nb, zb, mode == 6 ? "uxtw" : "sxtw");
        } else if (mode == 9) { /* st1 scatter, plain index */
            char zb[8];
            arm_zreg(zb, sizeof zb, rmf, esz);
            if (((w >> 21) & 1) && dtype > 0) snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, %s, lsl #%d]", lbuf, rb, nb, zb, dtype);
            else snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, %s]", lbuf, rb, nb, zb);
        } else if (mode == 8) { /* st1 scatter, index-first immediate */
            char zb[8];
            int64_t immv = (int64_t)rmf << dtype;
            arm_zreg(zb, sizeof zb, rn, esz);
            if (immv) snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, #0x%llx]", lbuf, rb, zb, (unsigned long long)immv);
            else snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", lbuf, rb, zb);
        } else if (mode == 12) { /* str (vector register) */
            char ib[16];
            uint32_t imm9 = (((w >> 21) & 1u) << 8) | (((uint32_t)rmf) << 3) | ((w >> 10) & 7u);
            int64_t immv = sext(imm9, 9);
            fmt_arm_simm(ib, sizeof ib, immv);
            if (immv) snprintf(o->operands, sizeof o->operands, "z%u, [%s, %s, mul vl]", (unsigned)rd, nb, ib);
            else snprintf(o->operands, sizeof o->operands, "z%u, [%s]", (unsigned)rd, nb);
        } else if (mode == 14) { /* quad immediate, mul vl */
            char ib[16];
            int64_t immv = sext((uint32_t)(rmf & 15), 4) * nreg;
            fmt_arm_simm(ib, sizeof ib, immv);
            if (immv) snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, %s, mul vl]", lbuf, rb, nb, ib);
            else snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", lbuf, rb, nb);
        } else if (mode == 15) { /* st1q scatter, index first */
            char zb[8], xb[8];
            arm_zreg(zb, sizeof zb, rn, 3);
            if (rmf == 31) snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", lbuf, rb, zb);
            else {
                arm_reg(xb, sizeof xb, 1, rmf, false);
                snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, %s]", lbuf, rb, zb, xb);
            }
        } else if (mode == 2) snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", lbuf, rb, nb);
        else if (mode == 1) {
            arm_reg(pb, sizeof pb, 1, rmf, false);
            if (lesz < 0) lesz = esz;
            if (lesz > 0) snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, %s, lsl #%d]", lbuf, rb, nb, pb, lesz);
            else snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, %s]", lbuf, rb, nb, pb);
        } else {
            int64_t offv = imm4 * nreg;
            fmt_arm_simm(sb, sizeof sb, offv);
            if (offv) snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, %s, mul vl]", lbuf, rb, nb, sb);
            else snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", lbuf, rb, nb);
        }
        set_text(o); return 4;
    }
    if (((w >> 24) & 0xBEu) == 0x84u) { /* SVE gather loads / PRF / LD1R / LDR mul-vl */
        int sz = (int)((w >> 23) & 3u), idxd = (int)((w >> 30) & 1u), ext = (int)((w >> 21) & 3u);
        int opA = (int)((w >> 13) & 7u), Rm = (int)((w >> 16) & 31u), Pg = (int)((w >> 10) & 7u);
        int Rn = (int)((w >> 5) & 31u), Rd = (int)(w & 31u);
        int isz = idxd ? 3 : 2, ff = opA & 1, sx = !((opA >> 1) & 1);
        char pb[8], nb[16], zb[16], zb2[16], xb[16], db[24], eb[24], pol[24], mnb[16];
        static const char *const LDS[4] = {"sb", "sh", "sw", "d"};
        static const char *const LDZ[4] = {"b", "h", "w", "d"};
        static const struct { const char *mn; int esz; int slog; } LR[16] = {
            {"ld1rb",0,0},{"ld1rb",1,0},{"ld1rb",2,0},{"ld1rb",3,0},
            {"ld1rsw",3,2},{"ld1rh",1,1},{"ld1rh",2,1},{"ld1rh",3,1},
            {"ld1rsh",3,1},{"ld1rsh",2,1},{"ld1rw",2,2},{"ld1rw",3,2},
            {"ld1rsb",3,0},{"ld1rsb",2,0},{"ld1rsb",1,0},{"ld1rd",3,3}};
        int bad = 0, destesz = sz == 3 ? 3 : isz;
        arm_preg(pb, sizeof pb, Pg);
        arm_reg(nb, sizeof nb, 1, Rn, true);
        arm_zreg(zb, sizeof zb, Rm, isz);
        arm_zreg(zb2, sizeof zb2, Rn, isz);
        arm_reg(xb, sizeof xb, 1, Rm, false);
        db[0] = '\0'; eb[0] = '\0'; pol[0] = '\0'; mnb[0] = '\0';
        if (sz == 3 && !idxd && opA < 4) { /* LDR/PRF (mul vl) */
            if (ext < 2) {
                int64_t imm9 = sext((uint32_t)((((w >> 21) & 1u) << 8) | ((uint32_t)Rm << 3) | (uint32_t)Pg), 9); /* imm9 = bit21,Rm,Pg */
                if ((opA != 0 && opA != 2) || (opA == 0 && Rd > 15)) bad = 1;
                else {
                    char ib[16];
                    fmt_arm_simm(ib, sizeof ib, imm9);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "ldr");
                    if (opA == 2) snprintf(db, sizeof db, "z%u", (unsigned)Rd);
                    else snprintf(db, sizeof db, "p%u", (unsigned)Rd);
                    if (imm9) snprintf(o->operands, sizeof o->operands, "%s, [%s, %s, mul vl]", db, nb, ib);
                    else snprintf(o->operands, sizeof o->operands, "%s, [%s]", db, nb);
                    set_text(o); return 4;
                }
            } else { /* PRF mul vl */
                int64_t imm6 = sext((uint32_t)((w >> 16) & 63u), 6);
                if (Rd >= 16) bad = 1;
                else {
                    char ib[16];
                    if ((Rd & 6) == 6) snprintf(pol, sizeof pol, "#0x%x", (unsigned)Rd);
                    else snprintf(pol, sizeof pol, "%sl%d%s", (Rd & 8) ? "pst" : "pld", ((Rd >> 1) & 3) + 1, (Rd & 1) ? "strm" : "keep");
                    fmt_arm_simm(ib, sizeof ib, imm6);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "prf%c", "bhwd"[opA]);
                    if (imm6) snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, %s, mul vl]", pol, pb, nb, ib);
                    else snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", pol, pb, nb);
                    set_text(o); return 4;
                }
            }
        }
        if (sz == 3 && !idxd && opA >= 4 && (ext == 1 || (ext == 0 && opA < 6))) bad = 1;
        if (bad) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        if (opA < 4 && sz == 0 && (ext & 1)) { /* PRF, GP-base vector index */
            int psz = opA;
            if (Rd >= 16) bad = 1;
            else {
                if ((Rd & 6) == 6) snprintf(pol, sizeof pol, "#0x%x", (unsigned)Rd);
                else snprintf(pol, sizeof pol, "%sl%d%s", (Rd & 8) ? "pst" : "pld", ((Rd >> 1) & 3) + 1, (Rd & 1) ? "strm" : "keep");
                if (ext == 1) snprintf(eb, sizeof eb, "%s", psz ? "uxtw #1" : "uxtw");
                if (ext == 1 && psz) snprintf(eb, sizeof eb, "uxtw #%d", psz);
                else if (ext == 3) snprintf(eb, sizeof eb, "%s", "sxtw");
                if (ext == 3 && psz) snprintf(eb, sizeof eb, "sxtw #%d", psz);
                snprintf(mnb, sizeof mnb, "prf%c", "bhwd"[psz]);
            }
            if (!bad) {
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mnb);
                if (eb[0]) snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, %s, %s]", pol, pb, nb, zb, eb);
                else snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, %s]", pol, pb, nb, zb);
                set_text(o); return 4;
            }
        } else if (opA < 4) { /* LD1/LDFF1, GP-base vector index */
            if ((sz == 3 && idxd && opA < 2) || (sz == 3 && !idxd) || (sx && isz <= sz)) bad = 1;
            if (!bad) {
                if (ext == 0) snprintf(eb, sizeof eb, "uxtw");
                else if (ext == 1) snprintf(eb, sizeof eb, "uxtw #%d", sz);
                else if (ext == 2) snprintf(eb, sizeof eb, "sxtw");
                else snprintf(eb, sizeof eb, "sxtw #%d", sz);
                snprintf(mnb, sizeof mnb, "%s1%s", ff ? "ldff" : "ld", sx ? LDS[sz] : LDZ[sz]);
                arm_zreg(db, sizeof db, Rd, destesz);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mnb);
                if (eb[0]) snprintf(o->operands, sizeof o->operands, "{ %s }, %s/z, [%s, %s, %s]", db, pb, nb, zb, eb);
                else snprintf(o->operands, sizeof o->operands, "{ %s }, %s/z, [%s, %s]", db, pb, nb, zb);
                set_text(o); return 4;
            }
        } else if (!idxd && ext >= 2) { /* LD1R replicate, immediate */
            int lri = (sz << 2) | (opA - 4);
            unsigned immv = ((unsigned)((w >> 16) & 63u)) << LR[lri].slog;
            arm_zreg(db, sizeof db, Rd, LR[lri].esz);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", LR[lri].mn);
            if (immv) snprintf(o->operands, sizeof o->operands, "{ %s }, %s/z, [%s, #0x%x]", db, pb, nb, immv);
            else snprintf(o->operands, sizeof o->operands, "{ %s }, %s/z, [%s]", db, pb, nb);
            set_text(o); return 4;
        } else if (ext == 0 && (opA == 4 || opA == 5)) { /* LDNT1, vector base + GP index */
            if (sz == 3 || (opA == 5 && idxd && sz >= 1) || (!ff && isz <= sz)) bad = 1;
            if (!bad) {
                if (sz == 0 && idxd && opA == 5) {
                    snprintf(o->mnemonic, sizeof o->mnemonic, "ld1q");
                    snprintf(db, sizeof db, "z%u.q", (unsigned)Rd);
                } else {
                    snprintf(mnb, sizeof mnb, "ldnt1%s", !ff ? LDS[sz] : LDZ[sz]);
                    arm_zreg(db, sizeof db, Rd, destesz);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mnb);
                }
                if (Rm == 31) snprintf(o->operands, sizeof o->operands, "{ %s }, %s/z, [%s]", db, pb, zb2);
                else snprintf(o->operands, sizeof o->operands, "{ %s }, %s/z, [%s, %s]", db, pb, zb2, xb);
                set_text(o); return 4;
            }
        } else if (ext == 0 && opA == 6 && idxd) { /* LDNT1, vector base + GP index */
            arm_zreg(db, sizeof db, Rd, destesz);
            snprintf(o->mnemonic, sizeof o->mnemonic, "ldnt1%s", LDZ[sz]);
            if (Rm == 31) snprintf(o->operands, sizeof o->operands, "{ %s }, %s/z, [%s]", db, pb, zb2);
            else snprintf(o->operands, sizeof o->operands, "{ %s }, %s/z, [%s, %s]", db, pb, zb2, xb);
            set_text(o); return 4;
        } else if (ext == 0 && (opA == 6 || opA == 7)) { /* PRF, GP+GP / vector base */
            if (Rd >= 16 || (opA == 6 && Rm == 31)) bad = 1;
            if (!bad) {
                if ((Rd & 6) == 6) snprintf(pol, sizeof pol, "#0x%x", (unsigned)Rd);
                else snprintf(pol, sizeof pol, "%sl%d%s", (Rd & 8) ? "pst" : "pld", ((Rd >> 1) & 3) + 1, (Rd & 1) ? "strm" : "keep");
                snprintf(mnb, sizeof mnb, "prf%c", "bhwd"[sz]);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mnb);
                if (opA == 6) {
                    if (sz) snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, %s, lsl #%d]", pol, pb, nb, xb, sz);
                    else snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, %s]", pol, pb, nb, xb);
                } else {
                    unsigned immv = ((unsigned)Rm) << sz;
                    if (immv) snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, #0x%x]", pol, pb, zb2, immv);
                    else snprintf(o->operands, sizeof o->operands, "%s, %s, [%s]", pol, pb, zb2);
                }
                set_text(o); return 4;
            }
        } else if (ext == 1) { /* LD1/LDFF1, vector base + immediate */
            unsigned immv = ((unsigned)Rm) << sz;
            if (sx && isz <= sz) bad = 1;
            if (!bad) {
                snprintf(mnb, sizeof mnb, "%s1%s", ff ? "ldff" : "ld", sx ? LDS[sz] : LDZ[sz]);
                arm_zreg(db, sizeof db, Rd, destesz);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mnb);
                if (immv) snprintf(o->operands, sizeof o->operands, "{ %s }, %s/z, [%s, #0x%x]", db, pb, zb2, immv);
                else snprintf(o->operands, sizeof o->operands, "{ %s }, %s/z, [%s]", db, pb, zb2);
                set_text(o); return 4;
            }
        } else if (ext == 3 && sz == 0 && idxd) { /* PRF, GP-base vector index plain/lsl */
            int psz = opA - 4;
            if (Rd >= 16) bad = 1;
            if (!bad) {
                if ((Rd & 6) == 6) snprintf(pol, sizeof pol, "#0x%x", (unsigned)Rd);
                else snprintf(pol, sizeof pol, "%sl%d%s", (Rd & 8) ? "pst" : "pld", ((Rd >> 1) & 3) + 1, (Rd & 1) ? "strm" : "keep");
                snprintf(o->mnemonic, sizeof o->mnemonic, "prf%c", "bhwd"[psz]);
                if (psz) snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, %s, lsl #%d]", pol, pb, nb, zb, psz);
                else snprintf(o->operands, sizeof o->operands, "%s, %s, [%s, %s]", pol, pb, nb, zb);
                set_text(o); return 4;
            }
        } else { /* ext >= 2, .d index: LD1/LDFF1 GP-base plain/lsl */
            if (sx && isz <= sz) bad = 1;
            if (!bad) {
                if (ext == 3) snprintf(eb, sizeof eb, "lsl #%d", sz);
                snprintf(mnb, sizeof mnb, "%s1%s", ff ? "ldff" : "ld", sx ? LDS[sz] : LDZ[sz]);
                arm_zreg(db, sizeof db, Rd, destesz);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mnb);
                if (eb[0]) snprintf(o->operands, sizeof o->operands, "{ %s }, %s/z, [%s, %s, %s]", db, pb, nb, zb, eb);
                else snprintf(o->operands, sizeof o->operands, "{ %s }, %s/z, [%s, %s]", db, pb, nb, zb);
                set_text(o); return 4;
            }
        }
        o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
    }
    if (((w >> 24) & 0xFFu) == 0x04u) { /* SVE integer arithmetic */
        int size = (w >> 22) & 3, b21 = (w >> 21) & 1;
        int opc = (w >> 16) & 31, opA = (w >> 13) & 7, pg = (w >> 10) & 7;
        int zn = (w >> 5) & 31;
        const char *mn = NULL;
        char z1[8], z2[8], z3[8], pb[8];
        if (!b21) { /* predicated */
            int mac = 0, src2 = zn;
            if (opA == 5) { /* predicated unary: sxt/abs/neg/cls/cnt/not/fabs... */
                static const char *const UN[16] = {
                    "sxtb", "uxtb", "sxth", "uxth", "sxtw", "uxtw", "abs", "neg",
                    "cls", "clz", "cnt", "cnot", "fabs", "fneg", "not", NULL };
                int uopc = opc & 15;
                mn = UN[uopc];
                if (mn && uopc < 2 && size < 1) mn = NULL;
                if (mn && uopc >= 2 && uopc < 4 && size < 2) mn = NULL;
                if (mn && (uopc == 4 || uopc == 5) && size != 3) mn = NULL;
                if (mn && (uopc == 12 || uopc == 13) && size < 1) mn = NULL;
                if (!mn) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                arm_zreg(z1, sizeof z1, rd, size);
                arm_zreg(z2, sizeof z2, zn, size);
                arm_preg(pb, sizeof pb, pg);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
                snprintf(o->operands, sizeof o->operands, "%s, %s/%s, %s", z1, pb, (opc & 16) ? "m" : "z", z2);
                set_text(o); return 4;
            }
            if (opA == 1) { /* horizontal reductions / movprfx */
                static const char *const QARR[4] = { "16b", "8h", "4s", "2d" };
                char dr[16];
                int quad = 0;
                dr[0] = '\0';
                switch (opc) {
                case 0: mn = "saddv"; snprintf(dr, sizeof dr, "d%u", (unsigned)rd); break;
                case 1: mn = "uaddv"; snprintf(dr, sizeof dr, "d%u", (unsigned)rd); break;
                case 5: mn = "addqv"; quad = 1; break;
                case 8: mn = "smaxv"; snprintf(dr, sizeof dr, "%c%u", "bhsd"[size], (unsigned)rd); break;
                case 9: mn = "umaxv"; snprintf(dr, sizeof dr, "%c%u", "bhsd"[size], (unsigned)rd); break;
                case 10: mn = "sminv"; snprintf(dr, sizeof dr, "%c%u", "bhsd"[size], (unsigned)rd); break;
                case 11: mn = "uminv"; snprintf(dr, sizeof dr, "%c%u", "bhsd"[size], (unsigned)rd); break;
                case 12: mn = "smaxqv"; quad = 1; break;
                case 13: mn = "umaxqv"; quad = 1; break;
                case 14: mn = "sminqv"; quad = 1; break;
                case 15: mn = "uminqv"; quad = 1; break;
                case 16: case 17: mn = "movprfx"; arm_zreg(dr, sizeof dr, rd, size); break;
                case 24: mn = "orv"; snprintf(dr, sizeof dr, "%c%u", "bhsd"[size], (unsigned)rd); break;
                case 25: mn = "eorv"; snprintf(dr, sizeof dr, "%c%u", "bhsd"[size], (unsigned)rd); break;
                case 26: mn = "andv"; snprintf(dr, sizeof dr, "%c%u", "bhsd"[size], (unsigned)rd); break;
                case 28: mn = "orqv"; quad = 1; break;
                case 29: mn = "eorqv"; quad = 1; break;
                case 30: mn = "andqv"; quad = 1; break;
                default: break;
                }
                if (!mn || (opc == 0 && size == 3)) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                if (quad) snprintf(dr, sizeof dr, "v%u.%s", (unsigned)rd, QARR[size]);
                arm_zreg(z2, sizeof z2, zn, size);
                arm_preg(pb, sizeof pb, pg);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
                if (opc == 16 || opc == 17) snprintf(o->operands, sizeof o->operands, "%s, %s/%s, %s", dr, pb, opc == 17 ? "m" : "z", z2);
                else snprintf(o->operands, sizeof o->operands, "%s, %s, %s", dr, pb, z2);
                set_text(o); return 4;
            }
            if (opA == 0) {
                switch (opc) {
                case 0: mn = "add"; break;
                case 1: mn = "sub"; break;
                case 3: mn = "subr"; break;
                case 4: mn = "addpt"; break;
                case 5: mn = "subpt"; break;
                case 8: mn = "smax"; break;
                case 9: mn = "umax"; break;
                case 10: mn = "smin"; break;
                case 11: mn = "umin"; break;
                case 12: mn = "sabd"; break;
                case 13: mn = "uabd"; break;
                case 16: mn = "mul"; break;
                case 18: mn = "smulh"; break;
                case 19: mn = "umulh"; break;
                case 20: mn = "sdiv"; break;
                case 21: mn = "udiv"; break;
                case 22: mn = "sdivr"; break;
                case 23: mn = "udivr"; break;
                case 24: mn = "orr"; break;
                case 25: mn = "eor"; break;
                case 26: mn = "and"; break;
                case 27: mn = "bic"; break;
                default: break;
                }
                if (mn && opc >= 20 && opc <= 23 && size < 2) mn = NULL;
                if (mn && (opc == 4 || opc == 5) && size != 3) mn = NULL; /* addpt/subpt are .d only */
            } else if (opA == 4 && opc < 16) { /* shifts by immediate */
                static const char *const SHR[16] = {
                    "asr", "lsr", NULL, "lsl", "asrd", NULL, "sqshl", "uqshl",
                    NULL, NULL, NULL, NULL, "srshr", "urshr", NULL, "sqshlu" };
                int imm5 = zn, esz2, R, shift;
                mn = SHR[opc];
                if (!mn) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                if (size == 0) {
                    if (imm5 < 16) { esz2 = 0; R = 16; if (imm5 < 8) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; } }
                    else { esz2 = 1; R = 32; }
                } else { esz2 = size == 1 ? 2 : 3; R = size == 2 ? 64 : 32; }
                if (opc == 3 || opc == 6 || opc == 7 || opc == 15) shift = size == 0 ? (imm5 & (imm5 < 16 ? 7 : 15)) : imm5 + (size == 3 ? 32 : 0);
                else shift = R - imm5;
                arm_zreg(z1, sizeof z1, rd, esz2);
                arm_zreg(z2, sizeof z2, rd, esz2);
                arm_preg(pb, sizeof pb, pg);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
                snprintf(o->operands, sizeof o->operands, "%s, %s/m, %s, #0x%x", z1, pb, z2, (unsigned)shift);
                set_text(o); return 4;
            } else if (opA == 4 && opc >= 24) { /* shifts by vector (destructive, shifting-count .d) */
                mn = opc == 24 ? "asr" : opc == 25 ? "lsr" : opc == 27 ? "lsl" : NULL;
                if (!mn || size == 3) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                arm_zreg(z1, sizeof z1, rd, size);
                arm_zreg(z2, sizeof z2, rd, size);
                arm_zreg(z3, sizeof z3, zn, 3);
                arm_preg(pb, sizeof pb, pg);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
                snprintf(o->operands, sizeof o->operands, "%s, %s/m, %s, %s", z1, pb, z2, z3);
                set_text(o); return 4;
            } else if (opA == 4) { /* shifts by vector */
                switch (opc) {
                case 16: mn = "asr"; break;
                case 17: mn = "lsr"; break;
                case 19: mn = "lsl"; break;
                case 20: mn = "asrr"; break;
                case 21: mn = "lsrr"; break;
                case 23: mn = "lslr"; break;
                default: break;
                }
            } else if (opA == 2 || opA == 3 || opA == 6 || opA == 7) { /* MAC */
                mac = 1;
                src2 = opc;
                mn = opA == 2 ? "mla" : opA == 3 ? "mls" : opA == 6 ? "mad" : "msb";
            }
            if (!mn) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            arm_zreg(z1, sizeof z1, rd, size);
            arm_zreg(z2, sizeof z2, mac ? (opA >= 6 ? opc : zn) : rd, size);
            arm_zreg(z3, sizeof z3, mac ? (opA >= 6 ? zn : opc) : src2, size);
            arm_preg(pb, sizeof pb, pg);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
            snprintf(o->operands, sizeof o->operands, "%s, %s/m, %s, %s", z1, pb, z2, z3);
            set_text(o); return 4;
        }
        if (b21 && opA == 3 && ((w >> 10) & 7) >= 6) { /* addqp / addsubp pairwise */
            arm_zreg(z1, sizeof z1, rd, size);
            arm_zreg(z2, sizeof z2, zn, size);
            arm_zreg(z3, sizeof z3, opc, size);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", ((w >> 10) & 7) == 6 ? "addqp" : "addsubp");
            snprintf(o->operands, sizeof o->operands, "%s, %s, %s", z1, z2, z3);
            set_text(o); return 4;
        }
        if (b21 && opA == 0 && size == 3 && ((w >> 10) & 7) >= 2 && ((w >> 10) & 7) <= 3) { /* addpt/subpt unpredicated */
            arm_zreg(z1, sizeof z1, rd, 3);
            arm_zreg(z2, sizeof z2, zn, 3);
            arm_zreg(z3, sizeof z3, opc, 3);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", ((w >> 10) & 7) == 2 ? "addpt" : "subpt");
            snprintf(o->operands, sizeof o->operands, "%s, %s, %s", z1, z2, z3);
            set_text(o); return 4;
        }
        if (b21 && opA == 2) { /* index / addvl family */
            if (!((w >> 12) & 1)) { /* index: bit10=start-reg, bit11=step-reg */
                char s1[16], s2[16], ib[16];
                int form = (w >> 10) & 3;
                arm_zreg(z1, sizeof z1, rd, size);
                if (form & 1) arm_reg(s1, sizeof s1, size == 3, zn, false);
                else { fmt_arm_simm(ib, sizeof ib, sext((w >> 5) & 31, 5)); snprintf(s1, sizeof s1, "%s", ib); }
                if (form & 2) arm_reg(s2, sizeof s2, size == 3, opc, false);
                else { fmt_arm_simm(ib, sizeof ib, sext((w >> 16) & 31, 5)); snprintf(s2, sizeof s2, "%s", ib); }
                snprintf(o->mnemonic, sizeof o->mnemonic, "index");
                snprintf(o->operands, sizeof o->operands, "%s, %s, %s", z1, s1, s2);
                set_text(o); return 4;
            }
            if (size == 3 || (size == 2 && opc != 31)) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            if (size == 2) { /* rdvl / rdsvl */
                char ib[16];
                fmt_arm_simm(ib, sizeof ib, sext((w >> 5) & 63, 6));
                arm_reg(z1, sizeof z1, 1, rd, false);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", ((w >> 11) & 1) ? "rdsvl" : "rdvl");
                snprintf(o->operands, sizeof o->operands, "%s, %s", z1, ib);
                set_text(o); return 4;
            }
            mn = ((w >> 11) & 1) ? (size == 0 ? "addsvl" : "addspl") : (size == 0 ? "addvl" : "addpl");
            {
                char ib[16];
                fmt_arm_simm(ib, sizeof ib, sext((w >> 5) & 63, 6));
                arm_reg(z1, sizeof z1, 1, rd, true);
                arm_reg(z2, sizeof z2, 1, opc, true);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
                snprintf(o->operands, sizeof o->operands, "%s, %s, %s", z1, z2, ib);
                set_text(o); return 4;
            }
        }
        if (b21 && opA == 7) { /* cnt / inc / dec by VL (GP register) */
            int b1210 = (w >> 10) & 7;
            const char *base = NULL;
            int form = 0; /* 0: x<Rd> only; 2: sq (x[,w]); 3: uq (w|x) */
            char pb2[40], patb[16], r1b[8], r2b[8];
            pb2[0] = '\0';
            if (zn == 31) {
                if (opc & 15) snprintf(pb2, sizeof pb2, ", all, mul #0x%x", (unsigned)((opc & 15) + 1));
            } else {
                if (zn == 0) snprintf(patb, sizeof patb, "pow2");
                else if (zn <= 8) snprintf(patb, sizeof patb, "vl%u", (unsigned)zn);
                else if (zn <= 13) snprintf(patb, sizeof patb, "vl%u", (unsigned)(1 << (zn - 5)));
                else if (zn <= 28) snprintf(patb, sizeof patb, "#0x%x", (unsigned)zn);
                else snprintf(patb, sizeof patb, "%s", zn == 29 ? "mul4" : "mul3");
                if (opc & 15) snprintf(pb2, sizeof pb2, ", %s, mul #0x%x", patb, (unsigned)((opc & 15) + 1));
                else snprintf(pb2, sizeof pb2, ", %s", patb);
            }
            if (b1210 == 0) { base = (opc >= 16) ? "inc" : "cnt"; form = 0; }
            else if (b1210 == 1) {
                if (opc < 16) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                base = "dec"; form = 0;
            } else if (b1210 >= 4) {
                base = b1210 == 4 ? "sqinc" : b1210 == 5 ? "uqinc" : b1210 == 6 ? "sqdec" : "uqdec";
                form = (b1210 == 4 || b1210 == 6) ? 2 : 3;
            } else { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            arm_reg(r1b, sizeof r1b, 1, rd, false);
            arm_reg(r2b, sizeof r2b, 0, rd, false);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s%c", base, "bhwd"[size]);
            if (form == 0) snprintf(o->operands, sizeof o->operands, "%s%s", r1b, pb2);
            else if (form == 2 && opc < 16) snprintf(o->operands, sizeof o->operands, "%s, %s%s", r1b, r2b, pb2);
            else if (form == 3 && opc < 16) snprintf(o->operands, sizeof o->operands, "%s%s", r2b, pb2);
            else snprintf(o->operands, sizeof o->operands, "%s%s", r1b, pb2);
            set_text(o); return 4;
        }
        if (b21 && opA == 4) { /* unpredicated shifts: vector (bits12-10<4) / immediate */
            int b1210 = (w >> 10) & 7;
            if (b1210 < 4) {
                mn = b1210 == 0 ? "asr" : b1210 == 1 ? "lsr" : b1210 == 3 ? "lsl" : NULL;
                if (!mn || size == 3) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                arm_zreg(z1, sizeof z1, rd, size);
                arm_zreg(z2, sizeof z2, zn, size);
                arm_zreg(z3, sizeof z3, opc, 3);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
                snprintf(o->operands, sizeof o->operands, "%s, %s, %s", z1, z2, z3);
                set_text(o); return 4;
            }
            mn = b1210 == 4 ? "asr" : b1210 == 5 ? "lsr" : b1210 == 7 ? "lsl" : NULL;
            {
                int imm5 = opc, esz2, R, shift;
                if (!mn) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                if (size == 0) {
                    if (imm5 < 16) { esz2 = 0; R = 16; if (imm5 < 8) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; } }
                    else { esz2 = 1; R = 32; }
                } else if (size == 1) { esz2 = 2; R = 32; }
                else if (size == 2) { esz2 = 3; R = 64; }
                else { esz2 = 3; R = 32; }
                if (b1210 == 7) shift = size == 3 ? imm5 + 32 : size == 0 ? (imm5 & (imm5 < 16 ? 7 : 15)) : imm5;
                else shift = R - imm5;
                arm_zreg(z1, sizeof z1, rd, esz2);
                arm_zreg(z2, sizeof z2, zn, esz2);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
                snprintf(o->operands, sizeof o->operands, "%s, %s, #0x%x", z1, z2, (unsigned)shift);
                set_text(o); return 4;
            }
        }
        if (b21 && opA == 6) { /* inc / dec by VL (vector) */
            int b1210 = (w >> 10) & 7;
            const char *base;
            char pb2[40], patb[16];
            if (size == 0 || b1210 > 3) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            if (opc >= 16) {
                if (b1210 > 1) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                base = b1210 ? "dec" : "inc";
            } else {
                static const char *const VL4[4] = { "sqinc", "uqinc", "sqdec", "uqdec" };
                base = VL4[b1210];
            }
            pb2[0] = '\0';
            if (zn == 31) {
                if (opc & 15) snprintf(pb2, sizeof pb2, ", all, mul #0x%x", (unsigned)((opc & 15) + 1));
            } else {
                if (zn == 0) snprintf(patb, sizeof patb, "pow2");
                else if (zn <= 8) snprintf(patb, sizeof patb, "vl%u", (unsigned)zn);
                else if (zn <= 13) snprintf(patb, sizeof patb, "vl%u", (unsigned)(1 << (zn - 5)));
                else if (zn <= 28) snprintf(patb, sizeof patb, "#0x%x", (unsigned)zn);
                else snprintf(patb, sizeof patb, "%s", zn == 29 ? "mul4" : "mul3");
                if (opc & 15) snprintf(pb2, sizeof pb2, ", %s, mul #0x%x", patb, (unsigned)((opc & 15) + 1));
                else snprintf(pb2, sizeof pb2, ", %s", patb);
            }
            arm_zreg(z1, sizeof z1, rd, size);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s%c", base, "bhwd"[size]);
            snprintf(o->operands, sizeof o->operands, "%s%s", z1, pb2);
            set_text(o); return 4;
        }
        if (b21 && opA == 5) { /* adr / ftssel */
            int b1210 = (w >> 10) & 7;
            if (b1210 <= 3) {
                int esz = size <= 1 ? 3 : size;
                arm_zreg(z1, sizeof z1, rd, esz);
                arm_zreg(z2, sizeof z2, zn, esz);
                arm_zreg(z3, sizeof z3, opc, esz);
                snprintf(o->mnemonic, sizeof o->mnemonic, "adr");
                if (size <= 1) {
                    if (b1210) snprintf(o->operands, sizeof o->operands, "%s, [%s, %s, %s #%d]", z1, z2, z3, size ? "uxtw" : "sxtw", b1210);
                    else snprintf(o->operands, sizeof o->operands, "%s, [%s, %s, %s]", z1, z2, z3, size ? "uxtw" : "sxtw");
                } else {
                    if (b1210) snprintf(o->operands, sizeof o->operands, "%s, [%s, %s, lsl #%d]", z1, z2, z3, b1210);
                    else snprintf(o->operands, sizeof o->operands, "%s, [%s, %s]", z1, z2, z3);
                }
                set_text(o); return 4;
            }
            if (b1210 == 4 && size >= 1) { /* ftssel */
                arm_zreg(z1, sizeof z1, rd, size);
                arm_zreg(z2, sizeof z2, zn, size);
                arm_zreg(z3, sizeof z3, opc, size);
                snprintf(o->mnemonic, sizeof o->mnemonic, "ftssel");
                snprintf(o->operands, sizeof o->operands, "%s, %s, %s", z1, z2, z3);
                set_text(o); return 4;
            }
            if (b1210 == 6 && size >= 1 && opc == 0) { /* fexpa */
                arm_zreg(z1, sizeof z1, rd, size);
                arm_zreg(z2, sizeof z2, zn, size);
                snprintf(o->mnemonic, sizeof o->mnemonic, "fexpa");
                snprintf(o->operands, sizeof o->operands, "%s, %s", z1, z2);
                set_text(o); return 4;
            }
            if (b1210 == 7 && opc == 0 && size == 0) { /* movprfx */
                snprintf(z1, sizeof z1, "z%u", (unsigned)rd);
                snprintf(z2, sizeof z2, "z%u", (unsigned)zn);
                snprintf(o->mnemonic, sizeof o->mnemonic, "movprfx");
                snprintf(o->operands, sizeof o->operands, "%s, %s", z1, z2);
                set_text(o); return 4;
            }
            o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
        }
        if (b21 && opA == 1 && ((w >> 10) & 7) >= 5) { /* xar / eor3 / bcax / bsl family */
            int b1210 = (w >> 10) & 7;
            if (b1210 == 5) { /* xar */
                int esz, imm;
                if (size == 0) {
                    if (opc >= 16) { esz = 1; imm = 32 - opc; }
                    else { esz = 0; imm = 16 - opc; if (imm > 8) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; } }
                } else if (size == 1) { esz = 2; imm = 32 - opc; }
                else if (size == 2) { esz = 3; imm = 64 - opc; }
                else { esz = 3; imm = 32 - opc; }
                arm_zreg(z1, sizeof z1, rd, esz);
                arm_zreg(z2, sizeof z2, zn, esz);
                snprintf(o->mnemonic, sizeof o->mnemonic, "xar");
                snprintf(o->operands, sizeof o->operands, "%s, %s, %s, #0x%x", z1, z1, z2, (unsigned)imm);
                set_text(o); return 4;
            }
            {
                const char *m3;
                if (b1210 == 6) {
                    if (size > 1) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                    m3 = size == 0 ? "eor3" : "bcax";
                } else {
                    static const char *const BSL4[4] = { "bsl", "bsl1n", "bsl2n", "nbsl" };
                    m3 = BSL4[size];
                }
                arm_zreg(z1, sizeof z1, rd, 3);
                arm_zreg(z2, sizeof z2, opc, 3);
                arm_zreg(z3, sizeof z3, zn, 3);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", m3);
                snprintf(o->operands, sizeof o->operands, "%s, %s, %s, %s", z1, z1, z2, z3);
                set_text(o); return 4;
            }
        }
        /* unpredicated */
        {
            int esz = size;
            if (opA == 0) {
                switch ((w >> 10) & 7) {
                case 0: mn = "add"; break;
                case 1: mn = "sub"; break;
                case 2: case 3: break;
                case 4: mn = "sqadd"; break;
                case 5: mn = "uqadd"; break;
                case 6: mn = "sqsub"; break;
                case 7: mn = "uqsub"; break;
                default: break;
                }
                if (mn && ((w >> 10) & 7) >= 2 && ((w >> 10) & 7) <= 3 && size < 2) mn = NULL;
            } else if (opA == 1 && ((w >> 10) & 7) == 4) {
                static const char *const LG4[4] = { "and", "orr", "eor", "bic" };
                mn = LG4[size]; esz = 3;
            } else if (opA == 3) {
                static const char *const ML3[6] = { "mul", "pmul", "smulh", "umulh", "sqdmulh", "sqrdmulh" };
                int ix = (w >> 10) & 7;
                if (ix <= 5 && !(ix == 1 && size != 0)) mn = ML3[ix];
            }
            if (!mn) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            arm_zreg(z1, sizeof z1, rd, esz);
            arm_zreg(z2, sizeof z2, zn, esz);
            arm_zreg(z3, sizeof z3, opc, esz);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
            if (opA == 1 && ((w >> 10) & 7) == 4 && size == 1 && opc == zn) {
                snprintf(o->mnemonic, sizeof o->mnemonic, "mov");
                snprintf(o->operands, sizeof o->operands, "%s, %s", z1, z2);
            } else snprintf(o->operands, sizeof o->operands, "%s, %s, %s", z1, z2, z3);
            set_text(o); return 4;
        }
    }
    if (((w >> 24) & 0xFFu) == 0x65u) { /* SVE FP arithmetic */
        int size = (w >> 22) & 3, b21 = (w >> 21) & 1;
        int opc = (w >> 16) & 31, opA = (w >> 13) & 7, pg = (w >> 10) & 7;
        int zn = (w >> 5) & 31;
        const char *mn = NULL;
        char z1[8], z2[8], z3[8], pb[8];
        if (size == 0 && opA != 5 && opA != 1 && opA != 0 && opA != 4) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        if (b21) { /* predicated MAC */
            static const char *const FMAC[8] = { "fmla","fmls","fnmla","fnmls","fmad","fmsb","fnmad","fnmsb" };
            if (size == 0) { /* BF16 MAC: bfmla/bfmls only, .h elements */
                if (opA > 1) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                mn = opA == 0 ? "bfmla" : "bfmls";
                arm_zreg(z1, sizeof z1, rd, 1);
                arm_zreg(z2, sizeof z2, zn, 1);
                arm_zreg(z3, sizeof z3, opc, 1);
                arm_preg(pb, sizeof pb, pg);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
                snprintf(o->operands, sizeof o->operands, "%s, %s/m, %s, %s", z1, pb, z2, z3);
                set_text(o); return 4;
            }
            mn = FMAC[opA];
            arm_zreg(z1, sizeof z1, rd, size);
            arm_zreg(z2, sizeof z2, zn, size);
            arm_zreg(z3, sizeof z3, opc, size);
            arm_preg(pb, sizeof pb, pg);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
            snprintf(o->operands, sizeof o->operands, "%s, %s/m, %s, %s", z1, pb, z2, z3);
            set_text(o); return 4;
        }
        if (opA == 5) { /* predicated FP unary: frint/fcvt/frecpx/fsqrt/conversions */
            int dsz = size, ssz = size;
            if (opc >= 16) { /* scvtf/ucvtf/fcvtz/frint32/64/flogb: sizes from (opc,size) */
                int Y = (opc >> 1) & 3, c = opc & 1;
                const char *mn2 = NULL;
                if (opc <= 23) {
                    if (size == 0) {
                        mn2 = c ? (opc <= 19 ? "frint32x" : "frint64x") : (opc <= 19 ? "frint32z" : "frint64z");
                        dsz = ssz = ((opc >> 1) & 1) ? 3 : 2;
                    } else if (size == 1) {
                        if (Y) { mn2 = c ? "ucvtf" : "scvtf"; dsz = 1; ssz = Y; }
                    } else if (size == 2) {
                        if (Y == 2) { mn2 = c ? "ucvtf" : "scvtf"; dsz = ssz = 2; }
                    } else if (Y != 1) {
                        mn2 = c ? "ucvtf" : "scvtf"; dsz = Y == 2 ? 2 : 3; ssz = Y == 0 ? 2 : 3;
                    }
                } else {
                    if (size == 0) {
                        if (!c && Y >= 1 && Y <= 3 && opc >= 26) { mn2 = "flogb"; dsz = ssz = Y; }
                    } else if (size == 1) {
                        if (opc >= 26) { mn2 = c ? "fcvtzu" : "fcvtzs"; dsz = Y; ssz = 1; }
                    } else if (size == 2) {
                        if (Y == 2) { mn2 = c ? "fcvtzu" : "fcvtzs"; dsz = ssz = 2; }
                    } else if (Y == 0) {
                        mn2 = c ? "fcvtzu" : "fcvtzs"; dsz = 2; ssz = 3;
                    } else if (Y >= 2) {
                        mn2 = c ? "fcvtzu" : "fcvtzs"; dsz = 3; ssz = Y == 2 ? 2 : 3;
                    }
                }
                if (!mn2) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                arm_zreg(z1, sizeof z1, rd, dsz);
                arm_zreg(z2, sizeof z2, zn, ssz);
                arm_preg(pb, sizeof pb, pg);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn2);
                snprintf(o->operands, sizeof o->operands, "%s, %s/m, %s", z1, pb, z2);
                set_text(o); return 4;
            }
            switch (opc) {
            case 0: mn = "frintn"; break;
            case 1: mn = "frintp"; break;
            case 2: mn = "frintm"; break;
            case 3: mn = "frintz"; break;
            case 4: mn = "frinta"; break;
            case 6: mn = "frintx"; break;
            case 7: mn = "frinti"; break;
            case 8: mn = "fcvt"; dsz = 1; if (size < 2) mn = NULL; break;
            case 9: mn = "fcvt"; ssz = 1; if (size < 2) mn = NULL; break;
            case 10:
                if (size == 0) { mn = "fcvtx"; dsz = 2; ssz = 3; }
                else if (size == 2) { mn = "bfcvt"; dsz = 1; ssz = 2; }
                else if (size == 3) { mn = "fcvt"; dsz = 2; ssz = 3; }
                break;
            case 11:
                if (size == 3) { mn = "fcvt"; dsz = 3; ssz = 2; }
                break;
            case 12: mn = "frecpx"; break;
            case 13: mn = "fsqrt"; break;
            default: break;
            }
            if (!mn || (size == 0 && opc != 10)) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            arm_zreg(z1, sizeof z1, rd, dsz);
            arm_zreg(z2, sizeof z2, zn, ssz);
            arm_preg(pb, sizeof pb, pg);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
            snprintf(o->operands, sizeof o->operands, "%s, %s/m, %s", z1, pb, z2);
            set_text(o); return 4;
        }
        if (opA == 1) { /* FP horizontal reductions / fcmp against zero / fadda */
            char dr[16];
            dr[0] = '\0';
            switch (opc) {
            case 0: mn = "faddv"; snprintf(dr, sizeof dr, "%c%u", "bhsd"[size], (unsigned)rd); break;
            case 4: mn = "fmaxnmv"; snprintf(dr, sizeof dr, "%c%u", "bhsd"[size], (unsigned)rd); break;
            case 5: mn = "fminnmv"; snprintf(dr, sizeof dr, "%c%u", "bhsd"[size], (unsigned)rd); break;
            case 6: mn = "fmaxv"; snprintf(dr, sizeof dr, "%c%u", "bhsd"[size], (unsigned)rd); break;
            case 7: mn = "fminv"; snprintf(dr, sizeof dr, "%c%u", "bhsd"[size], (unsigned)rd); break;
            case 16: mn = ((w >> 4) & 1) ? "fcmgt" : "fcmge"; break;
            case 17: mn = ((w >> 4) & 1) ? "fcmle" : "fcmlt"; break;
            case 18: mn = "fcmeq"; break;
            case 19: mn = "fcmne"; break;
            case 24: mn = "fadda"; snprintf(dr, sizeof dr, "%c%u", "bhsd"[size], (unsigned)rd); break;
            case 14: if (((w >> 10) & 7) == 4) mn = "frecpe"; break;
            case 15: if (((w >> 10) & 7) == 4) mn = "frsqrte"; break;
            default: break;
            }
            if (opc >= 8 && opc <= 13 && pg >= 4) { /* f1cvt/f2cvt/bf-cvt/scvtf/fcvtzsn conversions */
                static const char *const CV1[4] = { "f1cvt", "f2cvt", "bf1cvt", "bf2cvt" };
                static const char *const CVN[4] = { "fcvtn", "fcvtnb", "bfcvtn", "fcvtnt" };
                char mnb[16];
                if (opc == 8 || opc == 9) {
                    if (size != 0) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                    snprintf(mnb, sizeof mnb, "%s%s", CV1[pg - 4], opc == 9 ? "lt" : "");
                    arm_zreg(z1, sizeof z1, rd, 1);
                    arm_zreg(z2, sizeof z2, zn, 0);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mnb);
                    snprintf(o->operands, sizeof o->operands, "%s, %s", z1, z2);
                    set_text(o); return 4;
                }
                if (opc == 10) {
                    int ssz = (pg == 5 || pg == 7) ? 2 : 1;
                    if (size != 0 || (zn & 1)) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                    arm_zreg(z1, sizeof z1, rd, 0);
                    arm_zreg(z2, sizeof z2, zn & ~1, ssz);
                    arm_zreg(z3, sizeof z3, (zn & ~1) + 1, ssz);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", CVN[pg - 4]);
                    snprintf(o->operands, sizeof o->operands, "%s, { %s, %s }", z1, z2, z3);
                    set_text(o); return 4;
                }
                if (opc == 12) {
                    static const char *const CVF[4] = { "scvtf", "ucvtf", "scvtflt", "ucvtflt" };
                    if (size == 0) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                    arm_zreg(z1, sizeof z1, rd, size == 0 ? 1 : size);
                    arm_zreg(z2, sizeof z2, zn, size == 0 ? 0 : size - 1);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", CVF[pg - 4]);
                    snprintf(o->operands, sizeof o->operands, "%s, %s", z1, z2);
                    set_text(o); return 4;
                }
                /* opc == 13: fcvtzsn/fcvtzun narrow */
                if (opc != 13 || size == 0 || pg > 5 || (zn & 1)) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                arm_zreg(z1, sizeof z1, rd, size - 1);
                arm_zreg(z2, sizeof z2, zn & ~1, size);
                arm_zreg(z3, sizeof z3, (zn & ~1) + 1, size);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", pg == 4 ? "fcvtzsn" : "fcvtzun");
                snprintf(o->operands, sizeof o->operands, "%s, { %s, %s }", z1, z2, z3);
                set_text(o); return 4;
            }
            if (!mn || size == 0) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            arm_preg(pb, sizeof pb, pg);
            arm_zreg(z2, sizeof z2, zn, size);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
            if (opc == 14 || opc == 15) { arm_zreg(z1, sizeof z1, rd, size); snprintf(o->operands, sizeof o->operands, "%s, %s", z1, z2); }
            else if (opc >= 16 && opc <= 19) {
                char pbuf[8];
                if ((opc >= 18) && ((w >> 4) & 1)) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                snprintf(pbuf, sizeof pbuf, "p%u.%c", (unsigned)(w & 15u), "bhsd"[size]);
                snprintf(o->operands, sizeof o->operands, "%s, %s/z, %s, #0.0", pbuf, pb, z2);
            } else if (opc == 24) snprintf(o->operands, sizeof o->operands, "%s, %s, %s, %s", dr, pb, dr, z2);
            else snprintf(o->operands, sizeof o->operands, "%s, %s, %s", dr, pb, z2);
            set_text(o); return 4;
        }
        if (opA == 2 || opA == 3 || opA == 6 || (opA == 7 && ((w >> 4) & 1))) { /* FP compare (register) */
            int fb4 = (w >> 4) & 1;
            mn = opA == 2 ? (fb4 ? "fcmgt" : "fcmge") : opA == 3 ? (fb4 ? "fcmne" : "fcmeq") : opA == 6 ? (fb4 ? "facge" : "fcmuo") : "facgt";
            snprintf(z1, sizeof z1, "p%u.%c", w & 15u, "bhsd"[size]);
            arm_preg(pb, sizeof pb, pg);
            arm_zreg(z2, sizeof z2, zn, size);
            arm_zreg(z3, sizeof z3, opc, size);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
            snprintf(o->operands, sizeof o->operands, "%s, %s/z, %s, %s", z1, pb, z2, z3);
            set_text(o); return 4;
        }
        if (opA == 4) { /* predicated 3-op / ftmad */
            if (size == 0 && opc < 16) { /* BF16 predicated forms, .h elements */
                static const char *const B3[16] = { "bfadd","bfsub","bfmul",NULL,"bfmaxnm","bfminnm","bfmax","bfmin",NULL,"bfscale",NULL,NULL,NULL,NULL,NULL,NULL };
                if (!B3[opc]) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                arm_zreg(z1, sizeof z1, rd, 1);
                arm_zreg(z2, sizeof z2, rd, 1);
                arm_zreg(z3, sizeof z3, zn, 1);
                arm_preg(pb, sizeof pb, pg);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", B3[opc]);
                snprintf(o->operands, sizeof o->operands, "%s, %s/m, %s, %s", z1, pb, z2, z3);
                set_text(o); return 4;
            }
            if (opc < 16) {
                switch (opc) {
                case 0: mn = "fadd"; break;
                case 1: mn = "fsub"; break;
                case 2: mn = "fmul"; break;
                case 3: mn = "fsubr"; break;
                case 4: mn = "fmaxnm"; break;
                case 5: mn = "fminnm"; break;
                case 6: mn = "fmax"; break;
                case 7: mn = "fmin"; break;
                case 8: mn = "fabd"; break;
                case 9: mn = "fscale"; break;
                case 10: mn = "fmulx"; break;
                case 12: mn = "fdivr"; break;
                case 13: mn = "fdiv"; break;
                case 14: mn = "famax"; break;
                case 15: mn = "famin"; break;
                default: break;
                }
                if (!mn) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                arm_zreg(z1, sizeof z1, rd, size);
                arm_zreg(z2, sizeof z2, rd, size);
                arm_zreg(z3, sizeof z3, zn, size);
                arm_preg(pb, sizeof pb, pg);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
                snprintf(o->operands, sizeof o->operands, "%s, %s/m, %s, %s", z1, pb, z2, z3);
                set_text(o); return 4;
            }
            if (opc < 24 && size >= 1 && pg == 0) { /* ftmad */
                arm_zreg(z1, sizeof z1, rd, size);
                arm_zreg(z3, sizeof z3, zn, size);
                snprintf(o->mnemonic, sizeof o->mnemonic, "ftmad");
                snprintf(o->operands, sizeof o->operands, "%s, %s, %s, #0x%x", z1, z1, z3, opc & 7);
                set_text(o); return 4;
            }
            if (size == 0 || ((w >> 6) & 15)) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            { /* immediate compare-to-const forms: bit5 selects #1.0, else fadd-family #0.5 / fmax-family #0.0 */
                static const char *const IM3[8] = { "fadd","fsub","fmul","fsubr","fmaxnm","fminnm","fmax","fmin" };
                arm_zreg(z1, sizeof z1, rd, size);
                arm_zreg(z2, sizeof z2, rd, size);
                arm_preg(pb, sizeof pb, pg);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", IM3[opc - 24]);
                snprintf(o->operands, sizeof o->operands, "%s, %s/m, %s, %s", z1, pb, z2, ((w >> 5) & 1) ? (opc == 26 ? "#2.0" : "#1.0") : (opc < 28 ? "#0.5" : "#0.0"));
                set_text(o); return 4;
            }
            o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
        }
        if (opA == 0) { /* unpredicated FP */
            if (size == 0) { /* BF16: pg-field 0/1/2 = bfadd/bfsub/bfmul */
                static const char *const BFU[3] = { "bfadd", "bfsub", "bfmul" };
                int pf = (w >> 10) & 7;
                if (pf > 2) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                arm_zreg(z1, sizeof z1, rd, 1);
                arm_zreg(z2, sizeof z2, zn, 1);
                arm_zreg(z3, sizeof z3, opc, 1);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", BFU[pf]);
                snprintf(o->operands, sizeof o->operands, "%s, %s, %s", z1, z2, z3);
                set_text(o); return 4;
            }
            switch ((w >> 10) & 7) {
            case 0: mn = "fadd"; break;
            case 1: mn = "fsub"; break;
            case 2: mn = "fmul"; break;
            case 3: mn = "ftsmul"; break;
            case 6: mn = "frecps"; break;
            case 7: mn = "frsqrts"; break;
            default: break;
            }
            if (!mn) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            arm_zreg(z1, sizeof z1, rd, size);
            arm_zreg(z2, sizeof z2, zn, size);
            arm_zreg(z3, sizeof z3, opc, size);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
            snprintf(o->operands, sizeof o->operands, "%s, %s, %s", z1, z2, z3);
            set_text(o); return 4;
        }
        o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
    }
    if (((w >> 24) & 0xFFu) == 0x24u) { /* SVE compare (register) */
        if ((w >> 21) & 1) { /* compare immediate */
            int size = (w >> 22) & 3;
            static const char *const CIM[2][2] = { { "cmphs", "cmphi" }, { "cmplo", "cmpls" } };
            char zn2[8];
            arm_zreg(zn2, sizeof zn2, (w >> 5) & 31, size);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", CIM[(w >> 13) & 1][(w >> 4) & 1]);
            snprintf(o->operands, sizeof o->operands, "p%u.%c, p%u/z, %s, #0x%x", w & 15u, "bhsd"[size], (w >> 10) & 7u, zn2, (unsigned)((w >> 14) & 0x7F));
            set_text(o); return 4;
        }
        static const char *const CMN[8][2] = {
            { "cmphs", "cmphi" }, { "cmpeq", "cmpne" }, { "cmpge", "cmpgt" }, { "cmplt", "cmple" },
            { "cmpge", "cmpgt" }, { "cmpeq", "cmpne" }, { "cmphs", "cmphi" }, { "cmplo", "cmpls" } };
        static const int CMW[8] = { 0, 1, 1, 1, 0, 0, 1, 1 }; /* Zm element .d when 1 */
        int size = (w >> 22) & 3, copp = (w >> 13) & 7, zm = (w >> 16) & 31, zn2 = (w >> 5) & 31;
        char z1[8], z2[8], z3[8];
        if (size == 3 && copp != 0 && copp != 4 && copp != 5) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        snprintf(z1, sizeof z1, "p%u.%c", w & 15u, "bhsd"[size]);
        arm_zreg(z2, sizeof z2, zn2, size);
        arm_zreg(z3, sizeof z3, zm, CMW[copp] ? 3 : size);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", CMN[copp][(w >> 4) & 1]);
        snprintf(o->operands, sizeof o->operands, "%s, p%u/z, %s, %s", z1, (w >> 10) & 7u, z2, z3);
        set_text(o); return 4;
    }
    if (((w >> 24) & 0xFFu) == 0x25u) { /* SVE compares / predicate ops */
        int size = (w >> 22) & 3, b21 = (w >> 21) & 1;
        int opc = (w >> 16) & 31, opA = (w >> 13) & 7, pg = (w >> 10) & 7;
        int b4 = (w >> 4) & 1;
        if (!b21) {
            char p1[8], p2[8], p3[8], z1[8], ib[16];
            if (opA == 0 || opA == 1 || opA == 4) { /* compare immediate */
                const char *mn2 = opA == 0 ? (b4 ? "cmpgt" : "cmpge")
                                    : opA == 1 ? (b4 ? "cmple" : "cmplt")
                                               : (b4 ? "cmpne" : "cmpeq");
                arm_zreg(z1, sizeof z1, (w >> 5) & 31, size);
                fmt_arm_simm(ib, sizeof ib, sext((uint32_t)opc, 5));
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn2);
                snprintf(o->operands, sizeof o->operands, "p%u.%c, p%u/z, %s, %s", w & 15u, "bhsd"[size], (unsigned)pg, z1, ib);
                set_text(o); return 4;
            }
            if (opA == 7 && (opc == 24 || opc == 25)) { /* ptrue/ptrues/pfalse/rdffr */
                int b1210 = (w >> 10) & 7, pat = (w >> 5) & 31;
                static const char *const VL[5] = { "vl16", "vl32", "vl64", "vl128", "vl256" };
                char pd[8], ps[24];
                if (b4) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                snprintf(pd, sizeof pd, "p%u.%c", w & 15u, "bhsd"[size]);
                if (b1210 == 0) { /* ptrue / ptrues */
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", opc == 24 ? "ptrue" : "ptrues");
                    if (pat == 31) snprintf(o->operands, sizeof o->operands, "%s", pd);
                    else {
                        if (pat == 0) snprintf(ps, sizeof ps, "pow2");
                        else if (pat <= 8) snprintf(ps, sizeof ps, "vl%u", (unsigned)pat);
                        else if (pat <= 13) snprintf(ps, sizeof ps, "%s", VL[pat - 9]);
                        else if (pat >= 29) snprintf(ps, sizeof ps, "%s", pat == 29 ? "mul4" : "mul3");
                        else snprintf(ps, sizeof ps, "#0x%x", (unsigned)pat);
                        snprintf(o->operands, sizeof o->operands, "%s, %s", pd, ps);
                    }
                    set_text(o); return 4;
                }
                if (b1210 == 1 && opc == 24 && size == 0 && pat == 0) { /* pfalse */
                    snprintf(o->mnemonic, sizeof o->mnemonic, "pfalse");
                    snprintf(o->operands, sizeof o->operands, "%s", pd);
                    set_text(o); return 4;
                }
                if (b1210 == 4) { /* rdffr / rdffrs */
                    if (opc == 24) {
                        if (size >= 2 || pat > 15) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", size == 1 ? "rdffrs" : "rdffr");
                        snprintf(o->operands, sizeof o->operands, "p%u.b, p%u/z", w & 15u, (unsigned)pat);
                        set_text(o); return 4;
                    }
                    if (size == 0 && pat == 0) { /* rdffr, no governing predicate */
                        snprintf(o->mnemonic, sizeof o->mnemonic, "rdffr");
                        snprintf(o->operands, sizeof o->operands, "p%u.b", w & 15u);
                        set_text(o); return 4;
                    }
                }
                o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
            }
            if (opA == 6 && !b4 && !((w >> 9) & 1) && ((opc == 24 && pg == 0 && size == 1) || (opc == 25 && pg == 1))) { /* pfirst / pnext */
                char sfx = (opc == 24) ? 'b' : "bhsd"[size];
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", opc == 24 ? "pfirst" : "pnext");
                snprintf(o->operands, sizeof o->operands, "p%u.%c, p%u, p%u.%c", w & 15u, sfx, (w >> 5) & 31u, w & 15u, sfx);
                set_text(o); return 4;
            }
            if ((opA & 6) == 6 && opc == 16 && size == 1 && (w & 31u) == 0) { /* ptest */
                snprintf(o->mnemonic, sizeof o->mnemonic, "ptest");
                snprintf(o->operands, sizeof o->operands, "p%u, p%u.b", (unsigned)(((opA & 1) << 3) | ((w >> 10) & 7u)), (w >> 5) & 15u);
                set_text(o); return 4;
            }
            if (opA == 2 || opA == 3 || opA == 6 || opA == 7) { /* predicated logical ops */
                int pg4 = pg | ((opA & 1) << 3);
                int b23 = (w >> 23) & 1, b22 = (w >> 22) & 1, b9 = (w >> 9) & 1;
                int b20 = (opc >> 4) & 1, pn2 = opc & 15;
                const char *mn2 = NULL;
                int selq = 0;
                snprintf(p1, sizeof p1, "p%u.b", w & 15u);
                snprintf(p2, sizeof p2, "p%u.b", (w >> 5) & 15u);
                snprintf(p3, sizeof p3, "p%u.b", (unsigned)pn2);
                if (b20) { /* brka/brkb (3 ops) / brkn (4th op repeats Pd) */
                    if (opA >= 6 || b9 || (pn2 & 7)) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                    if (pn2 & 8) {
                        if (b23 || b4) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", b22 ? "brkns" : "brkn");
                        snprintf(o->operands, sizeof o->operands, "%s, p%u/z, %s, %s", p1, (unsigned)pg4, p2, p1);
                    } else {
                        if (b22 && b4) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", b23 ? (b22 ? "brkbs" : "brkb") : (b22 ? "brkas" : "brka"));
                        snprintf(o->operands, sizeof o->operands, "%s, p%u/%c, %s", p1, (unsigned)pg4, b4 ? 'm' : 'z', p2);
                    }
                    set_text(o); return 4;
                }
                if (opA >= 6) {
                    if (!b23 && !b9) mn2 = b22 ? (b4 ? "brkpbs" : "brkpas") : (b4 ? "brkpb" : "brkpa");
                } else if (!b23 && !b9) mn2 = b4 ? (b22 ? "bics" : "bic") : (b22 ? "ands" : "and");
                else if (b23 && !b9) mn2 = b4 ? (b22 ? "orns" : "orn") : (b22 ? "orrs" : "orr");
                else if (!b23 && b9) {
                    if (!b4) mn2 = b22 ? "eors" : "eor";
                    else if (!b22) selq = 1; /* oracle prints this cell as sel */
                } else mn2 = b4 ? (b22 ? "nands" : "nand") : (b22 ? "nors" : "nor");
                if (!mn2 && !selq) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                if (!selq && !strcmp(mn2, "and") && pn2 == (int)((w >> 5) & 15u)) mn2 = "mov";
                else if (!selq && !strcmp(mn2, "ands") && pn2 == (int)((w >> 5) & 15u)) mn2 = "movs";

                if (selq && pn2 == (int)(w & 15u)) { /* sel with Pn2==Pd prints as mov (merge) */
                    snprintf(o->mnemonic, sizeof o->mnemonic, "mov");
                    snprintf(o->operands, sizeof o->operands, "%s, p%u/m, %s", p1, (unsigned)pg4, p2);
                    set_text(o); return 4;
                }
                if (!selq && (!strcmp(mn2, "eor") || !strcmp(mn2, "eors")) && pn2 == pg4) { /* eor with Pn2==Pg prints as not */
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", !strcmp(mn2, "eor") ? "not" : "nots");
                    snprintf(o->operands, sizeof o->operands, "%s, p%u/z, %s", p1, (unsigned)pg4, p2);
                    set_text(o); return 4;
                }
                if (!selq && (!strcmp(mn2, "orr") || !strcmp(mn2, "orrs")) && pn2 == (int)((w >> 5) & 15u) && pg4 == (int)((w >> 5) & 15u)) { /* orr with Pg==Pn1==Pn2 prints as mov */
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", !strcmp(mn2, "orr") ? "mov" : "movs");
                    snprintf(o->operands, sizeof o->operands, "%s, %s", p1, p2);
                    set_text(o); return 4;
                }
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", selq ? "sel" : mn2);
                if (selq) snprintf(o->operands, sizeof o->operands, "%s, p%u, %s, %s", p1, (unsigned)pg4, p2, p3);
                else if (!strcmp(mn2, "mov") || !strcmp(mn2, "movs")) snprintf(o->operands, sizeof o->operands, "%s, p%u/z, %s", p1, (unsigned)pg4, p2);
                else snprintf(o->operands, sizeof o->operands, "%s, p%u/z, %s, %s", p1, (unsigned)pg4, p2, p3);
                set_text(o); return 4;
            }
            o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
        }
        if (opA == 0) { /* whilelt/le/ge/gt/hs/hi/lo/ls */
            static const char *const WH[8] = { "whilege", "whilelt", "whilehs", "whilelo", "whilegt", "whilele", "whilehi", "whilels" };
            char r1[8], r2[8];
            int sf = (w >> 12) & 1;
            arm_reg(r1, sizeof r1, sf, (w >> 5) & 31, false);
            arm_reg(r2, sizeof r2, sf, opc, false);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", WH[((w >> 10) & 3) | (b4 << 2)]);
            snprintf(o->operands, sizeof o->operands, "p%u.%c, %s, %s", w & 15u, "bhsd"[size], r1, r2);
            set_text(o); return 4;
        }
        if (opA == 1 && pg == 4) { /* whilewr / whilerw */
            char r1[8], r2[8];
            arm_reg(r1, sizeof r1, 1, (w >> 5) & 31, false);
            arm_reg(r2, sizeof r2, 1, opc, false);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", b4 ? "whilerw" : "whilewr");
            snprintf(o->operands, sizeof o->operands, "p%u.%c, %s, %s", w & 15u, "bhsd"[size], r1, r2);
            set_text(o); return 4;
        }
        if (opA == 1 && pg == 0 && size >= 2 && !(w & 15u)) { /* ctermeq / ctermne */
            char r1[8], r2[8];
            arm_reg(r1, sizeof r1, size == 3, (w >> 5) & 31, false);
            arm_reg(r2, sizeof r2, size == 3, opc, false);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", b4 ? "ctermne" : "ctermeq");
            snprintf(o->operands, sizeof o->operands, "%s, %s", r1, r2);
            set_text(o); return 4;
        }
        if (opA == 2 || opA == 3) {
            if (b4) { /* while-pair forms; opA3 pg>=4 is pext */
                static const char *const WH8[8] = { "whilege", "whilelt", "whilehs", "whilelo", "whilegt", "whilele", "whilehi", "whilels" };
                char r1[8], r2[8];
                unsigned pd = w & 15u;
                if (pg >= 4 && opA == 3) { /* pext / ptrue pn-form */
                    unsigned pnf = (w >> 5) & 31u;
                    unsigned idx = (pnf >> 3) & 3u;
                    if (pg == 6) {
                        if (opc != 0 || pnf != 0) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                        snprintf(o->mnemonic, sizeof o->mnemonic, "ptrue");
                        snprintf(o->operands, sizeof o->operands, "pn8.%c", "bhsd"[size]);
                        set_text(o); return 4;
                    }
                    if (opc != 0 || pg > 5 || (pg == 5 && idx > 1)) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                    snprintf(o->mnemonic, sizeof o->mnemonic, "pext");
                    if (pg == 4)
                        snprintf(o->operands, sizeof o->operands, "p%u.%c, pn%u[%u]", pd, "bhsd"[size], (pnf & 7u) | 8u, idx);
                    else
                        snprintf(o->operands, sizeof o->operands, "{ p%u.%c, p%u.%c }, pn%u[%u]", pd, "bhsd"[size], (pd + 1) & 15u, "bhsd"[size], (pnf & 7u) | 8u, idx);
                    set_text(o); return 4;
                }
                arm_reg(r1, sizeof r1, 1, (w >> 5) & 31, false);
                arm_reg(r2, sizeof r2, 1, opc, false);
                if (pg < 4) {
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", WH8[(pg & 3) | (int)(((pd >> 3) & 1u) << 2)]);
                    snprintf(o->operands, sizeof o->operands, "pn%u.%c, %s, %s, vlx%u", (pd & 7u) | 8u, "bhsd"[size], r1, r2, (unsigned)(opA == 2 ? 2 : 4));
                } else {
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", WH8[(pg & 3) | (int)((pd & 1u) << 2)]);
                    snprintf(o->operands, sizeof o->operands, "{ p%u.%c, p%u.%c }, %s, %s", pd & ~1u, "bhsd"[size], (pd & ~1u) + 1, "bhsd"[size], r1, r2);
                }
                set_text(o); return 4;
            }
            { /* psel */
                int V = (size << 3) | (opc >> 2), c = 0, idx;
                if ((w >> 9) & 1) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                char ec;
                if (!V) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                while (!((V >> c) & 1)) c++;
                if (c > 3) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                idx = V >> (c + 1);
                ec = "bhsd"[c];
                snprintf(o->mnemonic, sizeof o->mnemonic, "psel");
                snprintf(o->operands, sizeof o->operands, "p%u, p%u, p%u.%c[w%u, %d]", w & 15u, (unsigned)(pg | ((opA & 1) << 3)), (w >> 5) & 31u, ec, 12u + (unsigned)(opc & 3), idx);
                set_text(o); return 4;
            }
        }
        if (opA == 4 || opA == 5) { /* cntp / firstp / lastp / inc-dec predicate family */
            char r1[8];
            const char *mn2 = opc == 0 ? "cntp" : opc == 1 ? "firstp" : opc == 2 ? "lastp" : NULL;
            int pn = (w >> 5) & 31;
            if (opc == 0 && opA == 4 && pg == 0 && pn == 31) { /* cntp, pn-pair source */
                arm_reg(r1, sizeof r1, 1, (int)(w & 31u), false);
                snprintf(o->mnemonic, sizeof o->mnemonic, "cntp");
                snprintf(o->operands, sizeof o->operands, "%s, pn15.%c, vlx2", r1, "bhsd"[size]);
                set_text(o); return 4;
            }
            if (opc == 0 && opA == 4 && pn >= 16 && pg <= 1) { /* cntp, pn source */
                arm_reg(r1, sizeof r1, 1, (int)(w & 31u), false);
                snprintf(o->mnemonic, sizeof o->mnemonic, "cntp");
                snprintf(o->operands, sizeof o->operands, "%s, pn%u.%c, vlx%u", r1, (unsigned)(pn & 15), "bhsd"[size], (unsigned)(pg ? 4 : 2));
                set_text(o); return 4;
            }
            if (opA == 4 && pg == 4 && size == 0 && !b4 && !((w >> 9) & 1) && !(w & 15u)) { /* wrffr / setffr */
                if (opc == 8) {
                    snprintf(o->mnemonic, sizeof o->mnemonic, "wrffr");
                    snprintf(o->operands, sizeof o->operands, "p%u.b", (unsigned)((w >> 5) & 15u));
                    set_text(o); return 4;
                }
                if (opc == 12 && !((w >> 5) & 15u)) {
                    snprintf(o->mnemonic, sizeof o->mnemonic, "setffr");
                    snprintf(o->operands, sizeof o->operands, "");
                    set_text(o); return 4;
                }
            }
            if (opc >= 8 && opc <= 13 && opA == 4) { /* sqincp/uqincp/sqdecp/uqdecp/incp/decp */
                static const char *const INCM[6] = { "sqincp", "uqincp", "sqdecp", "uqdecp", "incp", "decp" };
                char r2[8];
                if (pn > 15) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", INCM[opc - 8]);
                if (pg == 0) { /* vector form */
                    if (size == 0) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                    arm_zreg(r1, sizeof r1, (int)(w & 31u), size);
                    snprintf(o->operands, sizeof o->operands, "%s, p%u.%c", r1, (unsigned)pn, "bhsd"[size]);
                } else if (pg == 2) { /* GP form, increment by register */
                    arm_reg(r1, sizeof r1, (opc != 9 && opc != 11), (int)(w & 31u), false);
                    if (opc == 8 || opc == 10) {
                        arm_reg(r2, sizeof r2, 0, (int)(w & 31u), false);
                        snprintf(o->operands, sizeof o->operands, "%s, p%u.%c, %s", r1, (unsigned)pn, "bhsd"[size], r2);
                    } else
                        snprintf(o->operands, sizeof o->operands, "%s, p%u.%c", r1, (unsigned)pn, "bhsd"[size]);
                } else if (pg == 3 && opc < 12) { /* GP form, increment by one */
                    arm_reg(r1, sizeof r1, 1, (int)(w & 31u), false);
                    snprintf(o->operands, sizeof o->operands, "%s, p%u.%c", r1, (unsigned)pn, "bhsd"[size]);
                } else { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                set_text(o); return 4;
            }
            if (!mn2 || pn > 15) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            arm_reg(r1, sizeof r1, 1, (int)(w & 31u), false);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn2);
            snprintf(o->operands, sizeof o->operands, "%s, p%u, p%u.%c", r1, (unsigned)(pg | ((opA & 1) << 3)), (unsigned)pn, "bhsd"[size]);
            set_text(o); return 4;
        }
        if (opA == 6) { /* integer immediate (two-operand destructive) */
            char z1[8], ib[16];
            int imm8 = (w >> 5) & 255;
            int sgn = 0;
            const char *mn2 = NULL;
            switch (opc) {
            case 0: mn2 = "add"; break;
            case 1: mn2 = "sub"; break;
            case 3: mn2 = "subr"; break;
            case 4: mn2 = "sqadd"; break;
            case 5: mn2 = "uqadd"; break;
            case 6: mn2 = "sqsub"; break;
            case 7: mn2 = "uqsub"; break;
            case 8: mn2 = "smax"; sgn = 1; break;
            case 9: mn2 = "umax"; break;
            case 10: mn2 = "smin"; sgn = 1; break;
            case 11: mn2 = "umin"; break;
            case 16: mn2 = "mul"; sgn = 1; break;
            case 24: mn2 = "mov"; break;
            case 25: mn2 = "fmov"; break;
            default: break;
            }
            if (!mn2) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            arm_zreg(z1, sizeof z1, (int)(w & 31u), size);
            if (opc == 25 && size == 0) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn2);
            if (opc == 25) snprintf(o->operands, sizeof o->operands, "%s, #%.8f", z1, arm_vfpexpand(imm8));
            else if (opc == 24) {
                uint64_t mv = (uint64_t)(int64_t)sext((uint32_t)imm8, 8);
                if (size == 0) mv &= 0xFFull;
                else if (size == 1) mv &= 0xFFFFull;
                else if (size == 2) mv &= 0xFFFFFFFFull;
                if (size == 3) snprintf(o->operands, sizeof o->operands, "%s, #0x%llx ; =%lld", z1, (unsigned long long)mv, (long long)(int64_t)mv);
                else snprintf(o->operands, sizeof o->operands, "%s, #0x%llx ; =%llu", z1, (unsigned long long)mv, (unsigned long long)mv);
            }
            else if (sgn) { fmt_arm_simm(ib, sizeof ib, sext((uint32_t)imm8, 8)); snprintf(o->operands, sizeof o->operands, "%s, %s, %s", z1, z1, ib); }
            else if (opc == 9 || opc == 11) snprintf(o->operands, sizeof o->operands, "%s, %s, #0x%x", z1, z1, (unsigned)imm8);
            else snprintf(o->operands, sizeof o->operands, "%s, %s, #0x%x ; =%u", z1, z1, (unsigned)imm8, (unsigned)imm8);
            set_text(o); return 4;
        }
        if (opA == 7 && (opc == 0 || opc == 1 || opc == 3 || opc == 4 || opc == 5 || opc == 6 || opc == 7 || opc == 24)) { /* immediate, imm8 << 8 */
            char z1[8];
            int imm16 = ((w >> 5) & 255) << 8;
            const char *mn2 = opc == 0 ? "add" : opc == 1 ? "sub" : opc == 3 ? "subr" : opc == 4 ? "sqadd" : opc == 5 ? "uqadd" : opc == 6 ? "sqsub" : opc == 7 ? "uqsub" : "mov";
            if (size == 0) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            arm_zreg(z1, sizeof z1, (int)(w & 31u), size);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn2);
            if (opc == 24) {
                uint64_t mv = (uint64_t)(int64_t)sext((uint32_t)imm16, 16);
                if (size == 1) mv &= 0xFFFFull;
                else if (size == 2) mv &= 0xFFFFFFFFull;
                if (imm16 == 0) snprintf(o->operands, sizeof o->operands, "%s, #0x%x, lsl #8", z1, 0u);
                else if (size == 3) snprintf(o->operands, sizeof o->operands, "%s, #0x%llx ; =%lld", z1, (unsigned long long)mv, (long long)(int64_t)mv);
                else snprintf(o->operands, sizeof o->operands, "%s, #0x%llx ; =%llu", z1, (unsigned long long)mv, (unsigned long long)mv);
            }
            else if (imm16 == 0) snprintf(o->operands, sizeof o->operands, "%s, %s, #0x%x, lsl #8", z1, z1, 0u);
            else snprintf(o->operands, sizeof o->operands, "%s, %s, #0x%x ; =%u", z1, z1, (unsigned)imm16, (unsigned)imm16);
            set_text(o); return 4;
        }
        o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
    }
    if (((w >> 24) & 0xFFu) == 0x05u && !((w >> 21) & 1)) { /* SVE logical immediate / MOV imm */
        int sz = (w >> 22) & 3, zd = (int)(w & 31u);
        char z1[8];
        if ((w >> 20) & 1) { /* MOV/FMOV (immediate, predicated) */
            int pg = (w >> 16) & 15, imm9 = (w >> 5) & 0x1FF;
            int esize = 8 << sz, shift = (imm9 >> 8) ? 8 : 0;
            uint64_t raw, v;
            if ((w >> 15) & 1) { /* FMOV immediate: sz!=0, bit14=1 (merge), bit13=0 */
                int imm8 = (w >> 5) & 0xFF;
                int sg, bb, cdv, E, i;
                double fv;
                if (sz == 0 || !((w >> 14) & 1) || ((w >> 13) & 1)) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                sg = (imm8 >> 7) & 1; bb = (imm8 >> 6) & 1; cdv = (imm8 >> 4) & 3;
                E = cdv + 1 - 4 * bb;
                fv = (double)(16 + (imm8 & 15));
                for (i = 0; i < 4 - E; i++) fv *= 0.5;
                if (sg) fv = -fv;
                arm_zreg(z1, sizeof z1, zd, sz);
                snprintf(o->mnemonic, sizeof o->mnemonic, "fmov");
                snprintf(o->operands, sizeof o->operands, "%s, p%u/m, #%.8f", z1, (unsigned)pg, fv);
                set_text(o); return 4;
            }
            if (shift && esize < 16) {
                o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
            }
            raw = (uint64_t)(imm9 & 0xFF) << shift;
            v = raw;
            if (raw >> (7 + shift)) v = raw | (~0ULL << (8 + shift));
            v &= esize == 64 ? ~0ULL : ((1ULL << esize) - 1);
            arm_zreg(z1, sizeof z1, zd, sz);
            snprintf(o->mnemonic, sizeof o->mnemonic, "mov");
            if ((imm9 & 0xFF) == 0 && shift)
                snprintf(o->operands, sizeof o->operands, "%s, p%u/%c, #0x0, lsl #8", z1, (unsigned)pg, ((w >> 14) & 1) ? 'm' : 'z');
            else if (sz == 3)
                snprintf(o->operands, sizeof o->operands, "%s, p%u/%c, #0x%llx ; =%lld", z1, (unsigned)pg, ((w >> 14) & 1) ? 'm' : 'z', (unsigned long long)v, (long long)v);
            else
                snprintf(o->operands, sizeof o->operands, "%s, p%u/%c, #0x%llx ; =%llu", z1, (unsigned)pg, ((w >> 14) & 1) ? 'm' : 'z', (unsigned long long)v, (unsigned long long)v);
            set_text(o); return 4;
        }
        { /* AND/BIC-class logical immediate (opc = bits23-22) */
            static const char *const LM2[3] = { "orr", "eor", "and" };
            int N = (w >> 17) & 1, immr = (w >> 11) & 63, imms = (w >> 5) & 63;
            int esize = ARM_SVEIMM_ESIZE2[N][imms];
            uint64_t v, mask;
            int rot;
            if (!esize || ((w >> 18) & 3u)) {
                o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
            }
            mask = esize == 64 ? ~0ULL : ((1ULL << esize) - 1ULL);
            v = ARM_SVEIMM_PAT[N][imms];
            rot = immr % esize;
            if (rot) v = ((v >> rot) | (v << (esize - rot))) & mask;
            arm_zreg(z1, sizeof z1, zd, esize == 8 ? 0 : esize == 16 ? 1 : esize == 32 ? 2 : 3);
            if (sz == 3) { /* mov / dupm (unpredicated) */
                if ((ARM_SVEIMM_DUPM2[N][imms] >> immr) & 1ULL) {
                    snprintf(o->mnemonic, sizeof o->mnemonic, "dupm");
                    snprintf(o->operands, sizeof o->operands, "%s, #0x%llx", z1, (unsigned long long)v);
                } else {
                    uint64_t lo = v & 0xFFFFULL;
                    uint64_t sev = (lo & 0x8000ULL) ? (lo | (~0ULL << 16)) : lo;
                    snprintf(o->mnemonic, sizeof o->mnemonic, "mov");
                    if (v <= 0xFFFFULL || (sev & mask) == v) {
                        if (esize == 64)
                            snprintf(o->operands, sizeof o->operands, "%s, #0x%llx ; =%lld", z1, (unsigned long long)v, (long long)v);
                        else
                            snprintf(o->operands, sizeof o->operands, "%s, #0x%llx ; =%llu", z1, (unsigned long long)v, (unsigned long long)v);
                    }
                    else
                        snprintf(o->operands, sizeof o->operands, "%s, #0x%llx", z1, (unsigned long long)v);
                }
            } else {
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", LM2[sz]);
                snprintf(o->operands, sizeof o->operands, "%s, %s, #0x%llx", z1, z1, (unsigned long long)v);
            }
            set_text(o); return 4;
        }
    }
    if (((w >> 24) & 0xFFu) == 0x05u && ((w >> 21) & 1)) { /* SVE copy / permutation */
        int size = (w >> 22) & 3, opc = (w >> 16) & 31, opA = (w >> 13) & 7, pg = (w >> 10) & 7;
        int zn = (w >> 5) & 31, zd = (int)(w & 31u);
        char z1[16], z2[16], z3[16], pb[8];
        if (opA == 0 && size == 2 && ((w >> 10) & 7) != 4 && ((w >> 10) & 7) != 5) { /* zip/uzp/trn .q */
            static const char *const PM0[8] = { "zip1", "zip2", "uzp1", "uzp2", NULL, NULL, "trn1", "trn2" };
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", PM0[(w >> 10) & 7]);
            snprintf(o->operands, sizeof o->operands, "z%u.q, z%u.q, z%u.q", (unsigned)zd, (unsigned)zn, (unsigned)opc);
            set_text(o); return 4;
        }
        if (opA == 0) { /* ext */
            int imm = ((opc & 31) << 3) | ((w >> 10) & 7);
            if (size > 1) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            snprintf(o->mnemonic, sizeof o->mnemonic, "ext");
            if (size == 0) snprintf(o->operands, sizeof o->operands, "z%u.b, z%u.b, z%u.b, #0x%x", (unsigned)zd, (unsigned)zd, (unsigned)zn, (unsigned)imm);
            else snprintf(o->operands, sizeof o->operands, "z%u.b, { z%u.b, z%u.b }, #0x%x", (unsigned)zd, (unsigned)zn, (unsigned)((zn + 1) & 31), (unsigned)imm);
            set_text(o); return 4;
        }
        if (opA == 1) {
            int b1210 = (w >> 10) & 7;
            if (b1210 == 0) { /* mov scalar/element to vector */
                int imm7 = (size << 5) | opc, p = 0;
                if (!imm7) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                while (!((imm7 >> p) & 1)) p++;
                if (p > 4) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                snprintf(o->mnemonic, sizeof o->mnemonic, "mov");
                if (imm7 == (1 << p)) { /* scalar source */
                    snprintf(o->operands, sizeof o->operands, "z%u.%c, %c%u", (unsigned)zd, "bhsdq"[p], "bhsdq"[p], (unsigned)zn);
                } else {
                    snprintf(o->operands, sizeof o->operands, "z%u.%c, z%u.%c[%d]", (unsigned)zd, "bhsdq"[p], (unsigned)zn, "bhsdq"[p], imm7 >> (p + 1));
                }
                set_text(o); return 4;
            }
            if (b1210 == 1) { /* dupq (size 0) / extq (size 1) */
                if (size == 0) {
                    int imm7 = opc, p = 0;
                    if (!imm7) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                    while (!((imm7 >> p) & 1)) p++;
                    if (p > 3) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                    snprintf(o->mnemonic, sizeof o->mnemonic, "dupq");
                    snprintf(o->operands, sizeof o->operands, "z%u.%c, z%u.%c[%d]", (unsigned)zd, "bhsdq"[p], (unsigned)zn, "bhsdq"[p], imm7 >> (p + 1));
                    set_text(o); return 4;
                }
                if (size == 1 && opc <= 15) { /* extq */
                    snprintf(o->mnemonic, sizeof o->mnemonic, "extq");
                    snprintf(o->operands, sizeof o->operands, "z%u.b, z%u.b, z%u.b, #0x%x", (unsigned)zd, (unsigned)zd, (unsigned)zn, (unsigned)opc);
                    set_text(o); return 4;
                }
                o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
            }
            if (b1210 == 6) { /* mov/insr from GP, pmov, unpk, rev (opc selects) */
                char gr[16];
                if (opc == 0 || opc == 4) { /* mov (wsp) / insr (wzr) from GP register */
                    arm_zreg(z1, sizeof z1, zd, size);
                    arm_reg(gr, sizeof gr, size == 3, zn, opc == 0);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", opc == 0 ? "mov" : "insr");
                    snprintf(o->operands, sizeof o->operands, "%s, %s", z1, gr);
                    set_text(o); return 4;
                }
                if (opc == 20) { /* insr from scalar register */
                    arm_zreg(z1, sizeof z1, zd, size);
                    snprintf(gr, sizeof gr, "%c%u", "bhsd"[size], (unsigned)zn);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "insr");
                    snprintf(o->operands, sizeof o->operands, "%s, %s", z1, gr);
                    set_text(o); return 4;
                }
                if (opc == 24) { /* rev vector */
                    arm_zreg(z1, sizeof z1, zd, size);
                    arm_zreg(z2, sizeof z2, zn, size);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "rev");
                    snprintf(o->operands, sizeof o->operands, "%s, %s", z1, z2);
                    set_text(o); return 4;
                }
                if (opc >= 8 && opc <= 15 && !(size == 0 && opc < 10) && ((opc & 1) ? (zn < 16) : (zd < 16))) { /* pmov */
                    int pe = size == 0 ? (opc >= 12 ? 1 : 0) : (size + 1 > 3 ? 3 : size + 1);
                    int lane = size == 0 ? (opc >= 12 ? ((opc >> 1) & 1) : -1) : (((size == 3) ? 4 : 0) | ((opc >> 1) & 3));
                    snprintf(o->mnemonic, sizeof o->mnemonic, "pmov");
                    if (!(opc & 1)) { /* vector -> predicate */
                        if (lane < 0) snprintf(o->operands, sizeof o->operands, "p%u.%c, z%u", (unsigned)zd, "bhsd"[pe], (unsigned)zn);
                        else snprintf(o->operands, sizeof o->operands, "p%u.%c, z%u[%d]", (unsigned)zd, "bhsd"[pe], (unsigned)zn, lane);
                    } else { /* predicate -> vector */
                        if (lane < 0) snprintf(o->operands, sizeof o->operands, "z%u, p%u.%c", (unsigned)zd, (unsigned)zn, "bhsd"[pe]);
                        else snprintf(o->operands, sizeof o->operands, "z%u[%d], p%u.%c", (unsigned)zd, lane, (unsigned)zn, "bhsd"[pe]);
                    }
                    set_text(o); return 4;
                }
                if (opc >= 16 && opc <= 19 && size >= 1) { /* sunpk/uunpk */
                    static const char *const UPK[4] = { "sunpklo", "sunpkhi", "uunpklo", "uunpkhi" };
                    arm_zreg(z1, sizeof z1, zd, size);
                    arm_zreg(z2, sizeof z2, zn, size - 1);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", UPK[opc - 16]);
                    snprintf(o->operands, sizeof o->operands, "%s, %s", z1, z2);
                    set_text(o); return 4;
                }
                o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
            }
            if (b1210 == 2 || b1210 == 3 || b1210 == 4 || b1210 == 5) { /* tbl / tbx / tbxq */
                arm_zreg(z1, sizeof z1, zd, size);
                arm_zreg(z2, sizeof z2, zn, size);
                arm_zreg(z3, sizeof z3, opc, size);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", b1210 == 3 ? "tbx" : b1210 == 5 ? "tbxq" : "tbl");
                if (b1210 == 3 || b1210 == 5) snprintf(o->operands, sizeof o->operands, "%s, %s, %s", z1, z2, z3);
                else if (b1210 == 4) snprintf(o->operands, sizeof o->operands, "%s, { %s }, %s", z1, z2, z3);
                else {
                    char z4[8];
                    arm_zreg(z4, sizeof z4, (zn + 1) & 31, size);
                    snprintf(o->operands, sizeof o->operands, "%s, { %s, %s }, %s", z1, z2, z4, z3);
                }
                set_text(o); return 4;
            }
            o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
        }
        if (opA == 2 || opA == 3) { /* zip/uzp/trn, predicate or vector; punpk/rev predicate */
            static const char *const PM[6] = { "zip1", "zip2", "uzp1", "uzp2", "trn1", "trn2" };
            int sub = (w >> 10) & 7;
            if (opA == 2 && sub == 0 && size == 0 && (opc == 16 || opc == 17)) { /* punpklo/hi */
                if (zd > 15 || zn > 15) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", opc == 16 ? "punpklo" : "punpkhi");
                snprintf(o->operands, sizeof o->operands, "p%u.h, p%u.b", (unsigned)zd, (unsigned)zn);
                set_text(o); return 4;
            }
            if (opA == 2 && sub == 0 && opc == 20) { /* rev predicate */
                if (zd > 15 || zn > 15) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                snprintf(o->mnemonic, sizeof o->mnemonic, "rev");
                snprintf(o->operands, sizeof o->operands, "p%u.%c, p%u.%c", (unsigned)zd, "bhsd"[size], (unsigned)zn, "bhsd"[size]);
                set_text(o); return 4;
            }
            if (sub > 5) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", PM[sub]);
            if (opA == 2) {
                if (zd > 15 || zn > 15 || opc > 15) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                snprintf(o->operands, sizeof o->operands, "p%u.%c, p%u.%c, p%u.%c", (unsigned)zd, "bhsd"[size], (unsigned)zn, "bhsd"[size], (unsigned)opc, "bhsd"[size]);
            } else {
                arm_zreg(z1, sizeof z1, zd, size);
                arm_zreg(z2, sizeof z2, zn, size);
                arm_zreg(z3, sizeof z3, opc, size);
                snprintf(o->operands, sizeof o->operands, "%s, %s, %s", z1, z2, z3);
            }
            set_text(o); return 4;
        }
        if (opA == 4 || opA == 5) { /* mov/compact/last/rev group */
            arm_preg(pb, sizeof pb, pg);
            if (opA == 4) {
                if (opc == 0) { /* mov scalar to vector, predicated */
                    arm_zreg(z1, sizeof z1, zd, size);
                    snprintf(z2, sizeof z2, "%c%u", "bhsd"[size], (unsigned)zn);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "mov");
                    snprintf(o->operands, sizeof o->operands, "%s, %s/m, %s", z1, pb, z2);
                    set_text(o); return 4;
                }
                if (opc == 1) { /* compact */
                    arm_zreg(z1, sizeof z1, zd, size);
                    arm_zreg(z2, sizeof z2, zn, size);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "compact");
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s", z1, pb, z2);
                    set_text(o); return 4;
                }
                if (opc == 2 || opc == 3) { /* lasta/lastb, FP destination */
                    snprintf(z1, sizeof z1, "%c%u", "bhsd"[size], (unsigned)zd);
                    arm_zreg(z2, sizeof z2, zn, size);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", opc == 2 ? "lasta" : "lastb");
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s", z1, pb, z2);
                    set_text(o); return 4;
                }
                if ((opc == 4 && size >= 1) || (opc == 5 && size >= 2) || (opc == 6 && size == 3) || opc == 7) { /* revb/revh/revw/rbit */
                    arm_zreg(z1, sizeof z1, zd, size);
                    arm_zreg(z2, sizeof z2, zn, size);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", opc == 4 ? "revb" : opc == 5 ? "revh" : opc == 6 ? "revw" : "rbit");
                    snprintf(o->operands, sizeof o->operands, "%s, %s/m, %s", z1, pb, z2);
                    set_text(o); return 4;
                }
                if (opc == 8 || opc == 9 || opc == 10 || opc == 11) { /* clasta/clastb */
                    arm_zreg(z2, sizeof z2, zn, size);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", (opc & 1) ? "clastb" : "clasta");
                    if (opc >= 10) { /* scalar FP-class destination */
                        snprintf(z1, sizeof z1, "%c%u", "bhsd"[size], (unsigned)zd);
                        snprintf(o->operands, sizeof o->operands, "%s, %s, %s, %s", z1, pb, z1, z2);
                    } else {
                        arm_zreg(z1, sizeof z1, zd, size);
                        snprintf(o->operands, sizeof o->operands, "%s, %s, %s, %s", z1, pb, z1, z2);
                    }
                    set_text(o); return 4;
                }
                if (opc == 12 || opc == 13) { /* splice tied / pair */
                    arm_zreg(z1, sizeof z1, zd, size);
                    arm_zreg(z2, sizeof z2, zn, size);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "splice");
                    if (opc == 12) snprintf(o->operands, sizeof o->operands, "%s, %s, %s, %s", z1, pb, z1, z2);
                    else {
                        arm_zreg(z3, sizeof z3, (zn + 1) & 31, size);
                        snprintf(o->operands, sizeof o->operands, "%s, %s, { %s, %s }", z1, pb, z2, z3);
                    }
                    set_text(o); return 4;
                }

                if (opc == 14 && size == 0) { /* revd merging */
                    snprintf(o->mnemonic, sizeof o->mnemonic, "revd");
                    snprintf(o->operands, sizeof o->operands, "z%u.q, %s/m, z%u.q", (unsigned)zd, pb, (unsigned)zn);
                    set_text(o); return 4;
                }
                if (opc == 17) { /* expand */
                    arm_zreg(z1, sizeof z1, zd, size);
                    arm_zreg(z2, sizeof z2, zn, size);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "expand");
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s", z1, pb, z2);
                    set_text(o); return 4;
                }
            } else { /* opA == 5: lasta/lastb, GP destination */
                if ((opc == 4 && size >= 1) || (opc == 5 && size >= 2) || (opc == 6 && size == 3) || opc == 7) { /* revb/revh/revw/rbit zeroing */
                    arm_zreg(z1, sizeof z1, zd, size);
                    arm_zreg(z2, sizeof z2, zn, size);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", opc == 4 ? "revb" : opc == 5 ? "revh" : opc == 6 ? "revw" : "rbit");
                    snprintf(o->operands, sizeof o->operands, "%s, %s/z, %s", z1, pb, z2);
                    set_text(o); return 4;
                }
                if (opc == 14 && size == 0) { /* revd zeroing */
                    snprintf(o->mnemonic, sizeof o->mnemonic, "revd");
                    snprintf(o->operands, sizeof o->operands, "z%u.q, %s/z, z%u.q", (unsigned)zd, pb, (unsigned)zn);
                    set_text(o); return 4;
                }
                if (opc == 16 || opc == 17) { /* clasta/clastb GP destination */
                    arm_zreg(z2, sizeof z2, zn, size);
                    arm_reg(z1, sizeof z1, size == 3, zd, false);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", opc == 17 ? "clastb" : "clasta");
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s, %s", z1, pb, z1, z2);
                    set_text(o); return 4;
                }
                if (opc == 8) { /* mov predicated from GP register */
                    char gr[8];
                    arm_zreg(z1, sizeof z1, zd, size);
                    arm_reg(gr, sizeof gr, size == 3, zn, true);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "mov");
                    snprintf(o->operands, sizeof o->operands, "%s, %s/m, %s", z1, pb, gr);
                    set_text(o); return 4;
                }
                if (opc <= 1) {
                    arm_reg(z1, sizeof z1, size == 3, zd, false);
                    arm_zreg(z2, sizeof z2, zn, size);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", opc == 0 ? "lasta" : "lastb");
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s", z1, pb, z2);
                    set_text(o); return 4;
                }
            }
            o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
        }
        if (opA == 6 || opA == 7) { /* sel; Zm==Zd prints as mov */
            int pg4 = pg | ((opA & 1) << 3);
            arm_zreg(z1, sizeof z1, zd, size);
            arm_zreg(z2, sizeof z2, zn, size);
            if (opc == zd) {
                char pb[8];
                snprintf(pb, sizeof pb, "p%u", (unsigned)pg4);
                snprintf(o->mnemonic, sizeof o->mnemonic, "mov");
                snprintf(o->operands, sizeof o->operands, "%s, %s/m, %s", z1, pb, z2);
                set_text(o); return 4;
            }
            arm_zreg(z3, sizeof z3, opc, size);
            snprintf(o->mnemonic, sizeof o->mnemonic, "sel");
            snprintf(o->operands, sizeof o->operands, "%s, p%u, %s, %s", z1, (unsigned)pg4, z2, z3);
            set_text(o); return 4;
        }
        o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
    }
    if (((w >> 24) & 0xFFu) == 0x45u) { /* SVE2 match / histcnt / histseg */
        int size = (w >> 22) & 3, opc = (w >> 16) & 31;
        int opA = (w >> 13) & 7, pg = (w >> 10) & 7;
        int zn = (w >> 5) & 31;
        char z1[8], z2[8], z3[8];
        if (((w >> 21) & 1) && opA == 4 && size <= 1) { /* match / nmatch */
            arm_zreg(z1, sizeof z1, zn, size);
            arm_zreg(z2, sizeof z2, opc, size);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", ((w >> 4) & 1) ? "nmatch" : "match");
            snprintf(o->operands, sizeof o->operands, "p%u.%c, p%u/z, %s, %s", w & 15u, "bhsd"[size], (unsigned)pg, z1, z2);
            set_text(o); return 4;
        }
        if (((w >> 21) & 1) && opA == 6 && size >= 2) { /* histcnt */
            arm_zreg(z1, sizeof z1, rd, size);
            arm_zreg(z2, sizeof z2, zn, size);
            arm_zreg(z3, sizeof z3, opc, size);
            snprintf(o->mnemonic, sizeof o->mnemonic, "histcnt");
            snprintf(o->operands, sizeof o->operands, "%s, p%u/z, %s, %s", z1, (unsigned)pg, z2, z3);
            set_text(o); return 4;
        }
        if (((w >> 21) & 1) && opA == 5 && size == 0 && pg == 0) { /* histseg */
            arm_zreg(z1, sizeof z1, rd, 0);
            arm_zreg(z2, sizeof z2, zn, 0);
            arm_zreg(z3, sizeof z3, opc, 0);
            snprintf(o->mnemonic, sizeof o->mnemonic, "histseg");
            snprintf(o->operands, sizeof o->operands, "%s, %s, %s", z1, z2, z3);
            set_text(o); return 4;
        }
        {
            int b21 = (w >> 21) & 1, idx = (w >> 10) & 7;
            const char *mn3 = NULL;
            int dsz3 = size, ssz3 = size, third = 1; /* 1: Zm; 0: no Zm; 2: imm */
            int imm3 = 0;
            if (!b21) {
                if (opA == 0 && size >= 1) {
                    static const char *const LW0[4] = { "saddl", "uaddl", "ssubl", "usubl" };
                    mn3 = LW0[(idx >> 1) & 3]; dsz3 = size; ssz3 = size - 1;
                } else if (opA == 1 && size >= 1 && idx >= 4) {
                    static const char *const LW1[4] = { "sabdlb", "sabdlt", "uabdlb", "uabdlt" };
                    mn3 = LW1[idx - 4]; dsz3 = size; ssz3 = size - 1; goto emit45;

                } else if (opA == 2 && size >= 1) {
                    static const char *const LW2[4] = { "saddw", "uaddw", "ssubw", "usubw" };
                    mn3 = LW2[(idx >> 1) & 3]; dsz3 = size; ssz3 = size - 1;
                    /* wide: Zn at dest size handled below via ssz3 for Zn override */
                    arm_zreg(z1, sizeof z1, rd, size);
                    arm_zreg(z2, sizeof z2, zn, size);
                    arm_zreg(z3, sizeof z3, opc, size - 1);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s%c", mn3, (idx & 1) ? 't' : 'b');
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s", z1, z2, z3);
                    set_text(o); return 4;
                } else if (opA == 3 && size == 0 && (idx == 2 || idx == 3)) { /* pmullb/pmullt .q<-d */
                    arm_zreg(z2, sizeof z2, zn, 3);
                    arm_zreg(z3, sizeof z3, opc, 3);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", idx == 2 ? "pmullb" : "pmullt");
                    snprintf(o->operands, sizeof o->operands, "z%u.q, %s, %s", (unsigned)rd, z2, z3);
                    set_text(o); return 4;
                } else if (opA == 3 && size >= 1 && !(idx >= 2 && idx <= 3 && size == 2)) {
                    static const char *const LW3[4] = { "sqdmull", "pmull", "smull", "umull" };
                    mn3 = LW3[(idx >> 1) & 3]; dsz3 = size; ssz3 = size - 1;
                } else if (opA == 4 && (idx == 4 || idx == 5)) {
                    mn3 = "eorbt"; dsz3 = size; ssz3 = size;
                    if (idx == 5) mn3 = "eortb"; goto emit45;
                } else if (opA == 4 && size >= 1 && idx == 0) { mn3 = "saddlbt"; dsz3 = size; ssz3 = size - 1; goto emit45; }
                else if (opA == 4 && size >= 1 && idx == 2) { mn3 = "ssublbt"; dsz3 = size; ssz3 = size - 1; goto emit45; }
                else if (opA == 4 && size >= 1 && idx == 3) { mn3 = "ssubltb"; dsz3 = size; ssz3 = size - 1; goto emit45; }
                else if (opA == 4 && idx == 6 && size != 1) { /* mma long (i8mm) */
                    mn3 = size == 0 ? "smmla" : size == 2 ? "usmmla" : "ummla";
                    dsz3 = 2; ssz3 = 0; goto emit45;
                } else if (opA == 5 && idx >= 4 && idx <= 6) { /* bext/bdep/bgrp */
                    mn3 = idx == 4 ? "bext" : idx == 5 ? "bdep" : "bgrp";
                    dsz3 = size; ssz3 = size; goto emit45;
                } else if (opA == 5 && idx <= 3) { /* shift left long */
                    static const char *const SH5[4] = { "sshllb", "sshllt", "ushllb", "ushllt" };
                    int esrc;
                    if (size == 0) {
                        if (opc < 8) goto word45;
                        if (opc >= 16) { esrc = 1; imm3 = opc - 16; } else { esrc = 0; imm3 = opc - 8; }
                    } else if (size == 1) { esrc = 2; imm3 = opc; }
                    else goto word45;
                    arm_zreg(z1, sizeof z1, rd, esrc + 1);
                    arm_zreg(z2, sizeof z2, zn, esrc);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", SH5[idx]);
                    snprintf(o->operands, sizeof o->operands, "%s, %s, #0x%x", z1, z2, (unsigned)imm3);
                    set_text(o); return 4;
                } else if (opA == 6 && size >= 1 && idx <= 3) {
                    static const char *const LW6[2] = { "sabal", "uabal" };
                    mn3 = LW6[(idx >> 1) & 1]; dsz3 = size; ssz3 = size - 1;
                } else if (opA == 6 && (idx == 4 || idx == 5)) {
                    mn3 = size < 2 ? "adcl" : "sbcl";
                    arm_zreg(z1, sizeof z1, rd, (size & 1) + 2);
                    arm_zreg(z2, sizeof z2, zn, (size & 1) + 2);
                    arm_zreg(z3, sizeof z3, opc, (size & 1) + 2);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s%c", mn3, idx == 4 ? 'b' : 't');
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s", z1, z2, z3);
                    set_text(o); return 4;
                } else if (opA == 6 && (idx == 6 || idx == 7) && opc <= 1) { /* cadd / sqcadd */
                    arm_zreg(z1, sizeof z1, rd, size);
                    arm_zreg(z2, sizeof z2, zn, size);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", opc ? "sqcadd" : "cadd");
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s, #%d", z1, z1, z2, idx == 6 ? 90 : 270);
                    set_text(o); return 4;
                } else if (opA == 7 && idx <= 5) { /* ssra family, shift by immediate */
                    static const char *const SH7[6] = { "ssra", "usra", "srsra", "ursra", "sri", "sli" };
                    int esz2, R, shift;
                    if (size == 0) {
                        if (opc < 16) { esz2 = 0; R = 16; if (opc < 8) goto word45; }
                        else { esz2 = 1; R = 32; }
                    } else if (size == 1) { esz2 = 2; R = 32; }
                    else if (size == 2) { esz2 = 3; R = 64; }
                    else { esz2 = 3; R = 32; }
                    if (idx == 5) shift = size == 3 ? opc + 32 : size == 0 ? (opc & (opc < 16 ? 7 : 15)) : opc;
                    else shift = R - opc;
                    arm_zreg(z1, sizeof z1, rd, esz2);
                    arm_zreg(z2, sizeof z2, zn, esz2);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", SH7[idx]);
                    snprintf(o->operands, sizeof o->operands, "%s, %s, #0x%x", z1, z2, (unsigned)shift);
                    set_text(o); return 4;
                } else if (opA == 7 && idx >= 6) {
                    mn3 = idx == 6 ? "saba" : "uaba"; dsz3 = size; ssz3 = size; goto emit45;
                }
            } else {
                if ((opA == 0 || opA == 1) && size == 2 && opc >= 16 && !(zn & 1) &&
                    ((((idx >> 1) & 3) == 1 && !(idx & 1)) || (opA == 1 && idx == 6))) { /* paired narrowing shift */
                    arm_zreg(z1, sizeof z1, rd, 1);
                    arm_zreg(z2, sizeof z2, zn, 2);
                    arm_zreg(z3, sizeof z3, (zn + 1) & 31, 2);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", opA == 0 ? "sqrshrun" : ((idx >> 1) & 3) == 1 ? "sqrshrn" : "uqrshrn");
                    snprintf(o->operands, sizeof o->operands, "%s, { %s, %s }, #0x%x", z1, z2, z3, (unsigned)(32 - opc));
                    set_text(o); return 4;
                }
                else if ((opA == 0 || opA == 1) && size <= 1) {
                    static const char *const NW0[4] = { "sqshrun", "sqrshrun", "shrn", "rshrn" };
                    static const char *const NW1[4] = { "sqshrn", "sqrshrn", "uqshrn", "uqrshrn" };
                    int R;
                    mn3 = (opA == 0 ? NW0 : NW1)[(idx >> 1) & 3];
                    third = 2;
                    if (size == 0) {
                        if (opc < 16) { dsz3 = 0; ssz3 = 1; R = 16; if (opc < 8) mn3 = NULL; }
                        else { dsz3 = 1; ssz3 = 2; R = 32; }
                    } else { dsz3 = 2; ssz3 = 3; R = 32; }
                    imm3 = R - opc;
                } else if (opA == 2 && idx <= 5) {
                    static const char *const NW2[3] = { "sqxtn", "uqxtn", "sqxtun" };
                    static const char *const CV2[3] = { "sqcvtn", "uqcvtn", "sqcvtun" };
                    if (size == 0 && opc == 8) { dsz3 = 0; ssz3 = 1; }
                    else if (size == 0 && opc == 16) { dsz3 = 1; ssz3 = 2; }
                    else if (size == 1 && opc == 0) { dsz3 = 2; ssz3 = 3; }
                    else if (size == 0 && opc == 17 && !(idx & 1) && !(zn & 1)) { /* paired narrow convert */
                        arm_zreg(z1, sizeof z1, rd, 1);
                        arm_zreg(z2, sizeof z2, zn, 2);
                        arm_zreg(z3, sizeof z3, zn + 1, 2);
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", CV2[(idx >> 1) & 3]);
                        snprintf(o->operands, sizeof o->operands, "%s, { %s, %s }", z1, z2, z3);
                        set_text(o); return 4;
                    } else goto word45;
                    mn3 = NW2[(idx >> 1) & 3]; third = 0;
                } else if (opA == 3 && size >= 1) {
                    static const char *const NW3[4] = { "addhn", "raddhn", "subhn", "rsubhn" };
                    mn3 = NW3[(idx >> 1) & 3]; dsz3 = size - 1; ssz3 = size;
                } else if (opA == 5) { /* LUTI lookup-table index (sve2p3) */
                    int lesz = -1, lpair = 0, lidxv = -1;
                    const char *lmn = NULL;
                    if (idx == 2) { lmn = "luti2"; lesz = 1; lidxv = size * 2; }
                    else if (idx == 6) { lmn = "luti2"; lesz = 1; lidxv = size * 2 + 1; }
                    else if (idx == 4) { lmn = "luti2"; lesz = 0; lidxv = size; }
                    else if (idx == 1 && (size & 1)) { lmn = "luti4"; lesz = 0; lidxv = size >> 1; }
                    else if (idx == 5) { lmn = "luti4"; lesz = 1; lpair = 1; lidxv = size; }
                    else if (idx == 7) { lmn = "luti4"; lesz = 1; lidxv = size; }
                    else if (idx == 3 && size == 0) { lmn = "luti6"; lesz = 0; lpair = 1; }
                    else if (idx == 3 && (size & 1)) { lmn = "luti6"; lesz = 1; lpair = 1; lidxv = size >> 1; }
                    if (!lmn) goto word45;
                    arm_zreg(z1, sizeof z1, rd, lesz);
                    arm_zreg(z2, sizeof z2, zn, lesz);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", lmn);
                    if (lpair) {
                        arm_zreg(z3, sizeof z3, (zn + 1) & 31, lesz);
                        if (lidxv >= 0) snprintf(o->operands, sizeof o->operands, "%s, { %s, %s }, z%u[%d]", z1, z2, z3, (unsigned)opc, lidxv);
                        else snprintf(o->operands, sizeof o->operands, "%s, { %s, %s }, z%u", z1, z2, z3, (unsigned)opc);
                    } else {
                        snprintf(o->operands, sizeof o->operands, "%s, { %s }, z%u[%d]", z1, z2, (unsigned)opc, lidxv);
                    }
                    set_text(o); return 4;
                } else if (opA == 7 && size == 0 && (idx == 6 || idx == 7) && !(rd & 1)) { /* pmull/pmlal pair dest .q<-d */
                    arm_zreg(z2, sizeof z2, zn, 3);
                    arm_zreg(z3, sizeof z3, opc, 3);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", idx == 6 ? "pmull" : "pmlal");
                    snprintf(o->operands, sizeof o->operands, "{ z%u.q, z%u.q }, %s, %s", (unsigned)rd, (unsigned)(rd + 1), z2, z3);
                    set_text(o); return 4;
                } else if (opA == 7 && size == 0) { /* SVE2 crypto mainline */
                    int esz7 = 0, tied7 = 0;
                    const char *cmn = NULL;
                    if (idx == 0 && opc == 2) { cmn = "aese"; tied7 = 1; }
                    else if (idx == 1 && opc == 2) { cmn = "aesd"; tied7 = 1; }
                    else if (idx == 0 && opc == 3) { cmn = "sm4e"; tied7 = 1; esz7 = 2; }
                    else if (idx == 4) { cmn = "sm4ekey"; esz7 = 2; }
                    else if (idx == 5) { cmn = "rax1"; esz7 = 3; }
                    else if (opc == 0 && (idx == 0 || idx == 1) && zn == 0) { cmn = idx == 0 ? "aesmc" : "aesimc"; tied7 = 2; }
                    else if ((idx == 2 || idx == 3) && ((opc & 3) == 2 || (opc & 3) == 3) && !(rd & 1) && ((opc & 4) == 0 || (rd & 3) == 0)) {
                        cmn = idx == 2 ? ((opc & 3) == 2 ? "aese" : "aesemc") : ((opc & 3) == 2 ? "aesd" : "aesdimc");
                        tied7 = 3;
                    }
                    if (!cmn) goto word45;
                    arm_zreg(z1, sizeof z1, rd, esz7);
                    arm_zreg(z2, sizeof z2, zn, esz7);
                    arm_zreg(z3, sizeof z3, opc, esz7);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", cmn);
                    if (tied7 == 2) snprintf(o->operands, sizeof o->operands, "%s, %s", z1, z1);
                    else if (tied7 == 3) {
                        if (opc & 4) snprintf(o->operands, sizeof o->operands, "{ z%u.b - z%u.b }, { z%u.b - z%u.b }, z%u.q[%u]", (unsigned)rd, (unsigned)(rd + 3), (unsigned)rd, (unsigned)(rd + 3), (unsigned)zn, (unsigned)((opc >> 3) & 3));
                        else snprintf(o->operands, sizeof o->operands, "{ z%u.b, z%u.b }, { z%u.b, z%u.b }, z%u.q[%u]", (unsigned)rd, (unsigned)(rd + 1), (unsigned)rd, (unsigned)(rd + 1), (unsigned)zn, (unsigned)((opc >> 3) & 3));
                    }
                    else if (tied7) snprintf(o->operands, sizeof o->operands, "%s, %s, %s", z1, z1, z2);
                    else snprintf(o->operands, sizeof o->operands, "%s, %s, %s", z1, z2, z3);
                    set_text(o); return 4;
                }
                if (mn3 && third == 1 && !(opA == 0 || opA == 1) && opA != 3) mn3 = NULL;
                if (mn3 && opA == 2) goto emit45n;
            }
            if (mn3 && third == 1) {
            emit45:
                arm_zreg(z1, sizeof z1, rd, dsz3);
                arm_zreg(z2, sizeof z2, zn, ssz3);
                arm_zreg(z3, sizeof z3, opc, ssz3);
                if (opA == 4 && !b21) snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn3);
                else if (opA == 5 && idx >= 4 && !b21) snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn3);
                else if (opA == 7 && idx >= 6 && !b21) snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn3);
                else if (opA == 1 && idx >= 4 && !b21) snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn3);
                else snprintf(o->mnemonic, sizeof o->mnemonic, "%s%c", mn3, (idx & 1) ? 't' : 'b');
                snprintf(o->operands, sizeof o->operands, "%s, %s, %s", z1, z2, z3);
                set_text(o); return 4;
            }
            if (mn3 && third == 0) {
            emit45n:
                arm_zreg(z1, sizeof z1, rd, dsz3);
                arm_zreg(z2, sizeof z2, zn, ssz3);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s%c", mn3, (idx & 1) ? 't' : 'b');
                snprintf(o->operands, sizeof o->operands, "%s, %s", z1, z2);
                set_text(o); return 4;
            }
            if (mn3 && third == 2) {
                arm_zreg(z1, sizeof z1, rd, dsz3);
                arm_zreg(z2, sizeof z2, zn, ssz3);
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s%c", mn3, (idx & 1) ? 't' : 'b');
                snprintf(o->operands, sizeof o->operands, "%s, %s, #0x%x", z1, z2, (unsigned)imm3);
                set_text(o); return 4;
            }
        word45:
            o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
        }
    }
    if (((w >> 24) & 0xFFu) == 0x44u) { /* SVE dot product (unpredicated) */
        int size = (w >> 22) & 3, opc = (w >> 16) & 31, b1210 = (w >> 10) & 7;
        int zn = (w >> 5) & 31;
        char z1[8], z2[8], z3[16], rot[16];
        const char *mn = NULL;
        int dsz = size, ssz = size - 1;
        rot[0] = '\0';
        if ((w >> 21) & 1) { /* by-element (lane) forms */
            int opA = (w >> 13) & 7;
            int eszL = size == 0 ? 1 : size;
            int lreg = size == 3 ? (opc & 15) : (opc & 7);
            int lidx = size == 3 ? ((opc >> 4) & 1) : size == 1 ? 4 + ((opc >> 3) & 3) : ((opc >> 3) & 3);
            int lidxL = size == 3 ? ((((opc >> 4) & 1) << 1) | ((b1210 >> 1) & 1)) : ((((opc >> 3) & 3) << 1) | ((b1210 >> 1) & 1));
            const char *mn2 = NULL;
            int dsz2 = eszL, ssz2 = eszL, zsz2 = eszL, lane2 = lidx;
            if (opA == 0) {
                if (b1210 == 0 || b1210 == 1) {
                    mn2 = b1210 ? "udot" : "sdot";
                    if (size < 2) mn2 = NULL; else { dsz2 = size; ssz2 = size - 2; zsz2 = ssz2; }
                }
                else if ((b1210 == 6 || b1210 == 7) && size == 2) { /* mixed-sign dot by element */
                    mn2 = b1210 == 6 ? "usdot" : "sudot";
                    dsz2 = size; ssz2 = size - 2; zsz2 = ssz2;
                }
                else if (b1210 == 2) mn2 = "mla";
                else if (b1210 == 3) mn2 = "mls";
                else if (b1210 == 4) mn2 = "sqrdmlah";
                else if (b1210 == 5) mn2 = "sqrdmlsh";
            } else if (opA == 1 && size >= 2) {
                mn2 = b1210 < 4 ? (b1210 & 1 ? "sqdmlalt" : "sqdmlalb") : (b1210 & 1 ? "sqdmlslt" : "sqdmlslb");
                dsz2 = size; ssz2 = size - 1; zsz2 = ssz2; lane2 = lidxL;
            } else if (opA == 2 && size >= 2) {
                if (b1210 <= 3) { mn2 = "cdot"; dsz2 = size; ssz2 = size - 2; zsz2 = ssz2; snprintf(rot, sizeof rot, ", #%d", b1210 * 90); }
            } else if (opA == 3 && size >= 2) {
                mn2 = b1210 < 4 ? "cmla" : "sqrdcmlah";
                dsz2 = size - 1; ssz2 = size - 1; zsz2 = ssz2;
                snprintf(rot, sizeof rot, ", #%d", (b1210 & 3) * 90);
            } else if (opA == 4 && size >= 2) {
                mn2 = b1210 < 4 ? (b1210 & 1 ? "smlalt" : "smlalb") : (b1210 & 1 ? "umlalt" : "umlalb");
                dsz2 = size; ssz2 = size - 1; zsz2 = ssz2; lane2 = lidxL;
            } else if (opA == 5 && size >= 2) {
                mn2 = b1210 < 4 ? (b1210 & 1 ? "smlslt" : "smlslb") : (b1210 & 1 ? "umlslt" : "umlslb");
                dsz2 = size; ssz2 = size - 1; zsz2 = ssz2; lane2 = lidxL;
            } else if (opA == 6 && size >= 2) {
                mn2 = b1210 < 4 ? (b1210 & 1 ? "smullt" : "smullb") : (b1210 & 1 ? "umullt" : "umullb");
                dsz2 = size; ssz2 = size - 1; zsz2 = ssz2; lane2 = lidxL;
            } else if (opA == 7) {
                if (size >= 2 && b1210 <= 3) {
                    mn2 = (b1210 & 1) ? "sqdmullt" : "sqdmullb";
                    dsz2 = size; ssz2 = size - 1; zsz2 = ssz2; lane2 = lidxL;
                }
                else if (b1210 == 4) mn2 = "sqdmulh";
                else if (b1210 == 5) mn2 = "sqrdmulh";
                else if (b1210 == 6) mn2 = "mul";
            }
            if (!mn2) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            arm_zreg(z1, sizeof z1, rd, dsz2);
            arm_zreg(z2, sizeof z2, zn, zsz2);
            snprintf(z3, sizeof z3, "z%u.%c[%d]", (unsigned)lreg, "bhsd"[ssz2], lane2);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn2);
            snprintf(o->operands, sizeof o->operands, "%s, %s, %s%s", z1, z2, z3, rot);
            set_text(o); return 4;
        }
        {
            int opA = (w >> 13) & 7;
            if (opA == 0 && size >= 1) {
                if (b1210 == 0) { mn = "sdot"; dsz = size; ssz = size - 2; if (size < 2) mn = NULL; }
                else if (b1210 == 1) { mn = "udot"; dsz = size; ssz = size - 2; if (size < 2) mn = NULL; }
                else if (b1210 == 2) { mn = "sqdmlalbt"; dsz = size; ssz = size - 1; }
                else if (b1210 == 3) { mn = "sqdmlslbt"; dsz = size; ssz = size - 1; }
                else { mn = "cdot"; dsz = size; ssz = size - 2; if (size < 2) mn = NULL; snprintf(rot, sizeof rot, ", #%d", (b1210 - 4) * 90); }
            } else if (opA == 1) {
                mn = b1210 < 4 ? "cmla" : "sqrdcmlah";
                dsz = size; ssz = size;
                snprintf(rot, sizeof rot, ", #%d", (b1210 & 3) * 90);
            } else if (opA == 2 && size >= 1) {
                static const char *const ML2[8] = { "smlalb", "smlalt", "umlalb", "umlalt", "smlslb", "smlslt", "umlslb", "umlslt" };
                mn = ML2[b1210]; dsz = size; ssz = size - 1;
            } else if (opA == 3) {
                if (b1210 <= 3) {
                    static const char *const ML3[4] = { "sqdmlalb", "sqdmlalt", "sqdmlslb", "sqdmlslt" };
                    if (size >= 1) { mn = ML3[b1210]; dsz = size; ssz = size - 1; }
                } else if (b1210 == 4) { mn = "sqrdmlah"; dsz = size; ssz = size; }
                else if (b1210 == 5) { mn = "sqrdmlsh"; dsz = size; ssz = size; }
                else if (b1210 == 6 && size == 2) { mn = "usdot"; dsz = size; ssz = size - 2; }
            } else if (opA == 4) { /* predicated shift/arith destructive */
                static const char *const PR4[32] = {
                    NULL, NULL, "srshl", "urshl", NULL, NULL, "srshlr", "urshlr",
                    "sqshl", "uqshl", "sqrshl", "uqrshl", "sqshlr", "uqshlr", "sqrshlr", "uqrshlr",
                    "shadd", "uhadd", "shsub", "uhsub", "srhadd", "urhadd", "shsubr", "uhsubr",
                    "sqadd", "uqadd", "sqsub", "uqsub", "suqadd", "usqadd", "sqsubr", "uqsubr"
                };
                mn = PR4[opc];
                if (mn) {
                    arm_zreg(z1, sizeof z1, rd, size);
                    arm_zreg(z2, sizeof z2, zn, size);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
                    snprintf(o->operands, sizeof o->operands, "%s, p%u/m, %s, %s", z1, (unsigned)b1210, z1, z2);
                    set_text(o); return 4;
                }
            } else if (opA == 5) {
                if (size == 2 && opc <= 3) { /* urecpe / ursqrte */
                    arm_zreg(z1, sizeof z1, rd, 2);
                    arm_zreg(z2, sizeof z2, zn, 2);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", (opc & 1) ? "ursqrte" : "urecpe");
                    snprintf(o->operands, sizeof o->operands, "%s, p%u/%s, %s", z1, (unsigned)b1210, opc >= 2 ? "z" : "m", z2);
                    set_text(o); return 4;
                } else if (opc >= 8 && opc <= 11) { /* sqabs / sqneg */
                    arm_zreg(z1, sizeof z1, rd, size);
                    arm_zreg(z2, sizeof z2, zn, size);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", (opc & 1) ? "sqneg" : "sqabs");
                    snprintf(o->operands, sizeof o->operands, "%s, p%u/%s, %s", z1, (unsigned)b1210, opc >= 10 ? "z" : "m", z2);
                    set_text(o); return 4;
                } else if ((opc == 4 || opc == 5) && size >= 1) { /* sadalp / uadalp */
                    arm_zreg(z1, sizeof z1, rd, size);
                    arm_zreg(z2, sizeof z2, zn, size - 1);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", opc == 4 ? "sadalp" : "uadalp");
                    snprintf(o->operands, sizeof o->operands, "%s, p%u/m, %s", z1, (unsigned)b1210, z2);
                    set_text(o); return 4;
                } else if (opc == 16) { /* subp pointer arithmetic */
                    arm_zreg(z1, sizeof z1, rd, size);
                    arm_zreg(z2, sizeof z2, zn, size);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "subp");
                    snprintf(o->operands, sizeof o->operands, "%s, p%u/m, %s, %s", z1, (unsigned)b1210, z1, z2);
                    set_text(o); return 4;
                } else if (opc == 17 || (opc >= 20 && opc <= 23)) { /* pairwise */
                    static const char *const PW5[4] = { "smaxp", "umaxp", "sminp", "uminp" };
                    arm_zreg(z1, sizeof z1, rd, size);
                    arm_zreg(z2, sizeof z2, zn, size);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", opc == 17 ? "addp" : PW5[opc - 20]);
                    snprintf(o->operands, sizeof o->operands, "%s, p%u/m, %s, %s", z1, (unsigned)b1210, z1, z2);
                    set_text(o); return 4;
                }
            } else if (opA == 6) {
                if (b1210 == 0) { mn = "sclamp"; dsz = size; ssz = size; }
                else if (b1210 == 1) { mn = "uclamp"; dsz = size; ssz = size; }
                else if ((b1210 == 2 || b1210 == 3) && size == 0) { mn = b1210 == 2 ? "sdot" : "udot"; dsz = 2; ssz = 1; }
                else if ((b1210 == 4 || b1210 == 6) && size == 3) { /* mlapt / madpt pointer arithmetic */
                    arm_zreg(z1, sizeof z1, rd, 3);
                    arm_zreg(z2, sizeof z2, zn, 3);
                    arm_zreg(z3, sizeof z3, opc, 3);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", b1210 == 4 ? "mlapt" : "madpt");
                    if (b1210 == 4) snprintf(o->operands, sizeof o->operands, "%s, %s, %s", z1, z2, z3);
                    else snprintf(o->operands, sizeof o->operands, "%s, %s, %s", z1, z3, z2);
                    set_text(o); return 4;
                }
                else if ((b1210 == 5 || b1210 == 7) && size >= 1) { /* widening abs-diff accumulate long */
                    mn = b1210 == 5 ? "sabal" : "uabal"; dsz = size; ssz = size - 1;
                }
                else if ((b1210 == 2 || b1210 == 3) && size == 2) { /* dot by element */
                    arm_zreg(z1, sizeof z1, rd, 2);
                    arm_zreg(z2, sizeof z2, zn, 1);
                    snprintf(z3, sizeof z3, "z%u.h[%d]", (unsigned)(opc & 7), (opc >> 3) & 3);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", b1210 == 2 ? "sdot" : "udot");
                    snprintf(o->operands, sizeof o->operands, "%s, %s, %s", z1, z2, z3);
                    set_text(o); return 4;
                }
            } else if (opA == 7) {
                if (b1210 <= 3) {
                    static const char *const ZP7[4] = { "zipq1", "zipq2", "uzpq1", "uzpq2" };
                    mn = ZP7[b1210]; dsz = size; ssz = size;
                } else if (b1210 == 6) { /* tblq, single table register */
                    arm_zreg(z1, sizeof z1, rd, size);
                    arm_zreg(z2, sizeof z2, zn, size);
                    arm_zreg(z3, sizeof z3, opc, size);
                    snprintf(o->mnemonic, sizeof o->mnemonic, "tblq");
                    snprintf(o->operands, sizeof o->operands, "%s, { %s }, %s", z1, z2, z3);
                    set_text(o); return 4;
                }
            }
        }
        if (!mn) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        arm_zreg(z1, sizeof z1, rd, dsz);
        arm_zreg(z2, sizeof z2, zn, ssz);
        arm_zreg(z3, sizeof z3, opc, ssz);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
        snprintf(o->operands, sizeof o->operands, "%s, %s, %s%s", z1, z2, z3, rot);
        set_text(o); return 4;
    }
    if (((w >> 24) & 0xFFu) == 0x64u) { /* SVE FP pairwise/complex/unary-zeroing */
        int size = (w >> 22) & 3, opc = (w >> 16) & 31, opA = (w >> 13) & 7, pg = (w >> 10) & 7;
        int zn = (w >> 5) & 31;
        char z1[8], z2[8], z3[16], pb[8], dr[16], suf[16];
        const char *mn = NULL, *psuf = "/z";
        int dsz = size, ssz = size, pair = 0, mode = 0;
        suf[0] = '\0'; dr[0] = '\0';
        if ((w >> 21) & 1) { /* FP by-element / vector forms */
            int eszL = size == 0 ? 1 : size;
            int lreg = size == 3 ? (opc & 15) : (opc & 7);
            int lidx = size == 3 ? ((opc >> 4) & 1) : size == 1 ? 4 + ((opc >> 3) & 3) : ((opc >> 3) & 3);
            int lidxL = (((opc >> 3) & 3) << 1) | ((pg >> 1) & 1);
            const char *mn4 = NULL;
            int dsz4 = eszL, ssz4 = eszL, lane4 = lidx, useLane = 1, rlreg = lreg;
            if (opA == 0) {
                if (pg == 0) mn4 = "fmla";
                else if (pg == 1) mn4 = "fmls";
                else if (pg == 2 && size <= 1) mn4 = "bfmla";
                else if (pg == 3 && size <= 1) mn4 = "bfmls";
                else if (pg >= 4 && size >= 2) { mn4 = "fcmla"; dsz4 = size - 1; ssz4 = size - 1; snprintf(suf, sizeof suf, ", #%d", (pg - 4) * 90); }
            } else if (opA == 1) {
                if (pg == 0) mn4 = "fmul";
                else if (pg == 1 && size >= 1) { mn4 = "fclamp"; useLane = 0; }
                else if (pg == 1 && size == 0) { mn4 = "bfclamp"; useLane = 0; }
                else if (pg == 2 && size <= 1) mn4 = "bfmul";
            } else if (opA == 2) {
                if (size == 0 && pg == 0) { mn4 = "fdot"; dsz4 = 2; ssz4 = 1; }
                else if (size == 1 && pg == 0) { mn4 = "bfdot"; dsz4 = 2; ssz4 = 1; lane4 = (opc >> 3) & 3; }
                else if (size == 2 && pg <= 3) { mn4 = (pg & 1) ? "fmlalt" : "fmlalb"; dsz4 = 2; ssz4 = 1; lane4 = lidxL; rlreg = opc & 7; }
                else if (size == 3 && pg <= 3) { mn4 = (pg & 1) ? "bfmlalt" : "bfmlalb"; dsz4 = 2; ssz4 = 1; lane4 = lidxL; rlreg = opc & 7; }
                else if (size <= 1 && pg == 1) { mn4 = "fdot"; dsz4 = size + 1; ssz4 = 0; lane4 = size == 0 ? lidxL : ((opc >> 3) & 3); rlreg = opc & 7; }
                else if (size == 0 && pg == 3) { mn4 = "fdot"; dsz4 = 1; ssz4 = 0; lane4 = lidxL; rlreg = opc & 7; }
                else if (size == 0 && pg >= 4) { mn4 = "fmlalb"; dsz4 = 1; ssz4 = 0; lane4 = (((opc >> 3) & 3) << 2) | (pg & 3); rlreg = opc & 7; }
                else if (size == 2 && pg >= 4) { mn4 = "fmlalt"; dsz4 = 1; ssz4 = 0; lane4 = (((opc >> 3) & 3) << 2) | (pg & 3); rlreg = opc & 7; }
            } else if (opA == 3) {
                if (size == 2 && pg <= 3) { mn4 = (pg & 1) ? "fmlslt" : "fmlslb"; dsz4 = 2; ssz4 = 1; lane4 = lidxL; rlreg = opc & 7; }
                else if (size == 3 && pg <= 3) { mn4 = (pg & 1) ? "bfmlslt" : "bfmlslb"; dsz4 = 2; ssz4 = 1; lane4 = lidxL; rlreg = opc & 7; }
            } else if (opA == 4) {
                useLane = 0;
                if (size == 0 && pg == 0) { mn4 = "fdot"; dsz4 = 2; ssz4 = 1; }
                else if (size == 1 && pg == 0) { mn4 = "bfdot"; dsz4 = 2; ssz4 = 1; }
                else if (size == 2 && pg <= 1) { mn4 = pg ? "fmlalt" : "fmlalb"; dsz4 = 2; ssz4 = 1; }
                else if (size == 3 && pg <= 1) { mn4 = pg ? "bfmlalt" : "bfmlalb"; dsz4 = 2; ssz4 = 1; }
                else if (size <= 1 && pg == 1) { mn4 = "fdot"; dsz4 = size + 1; ssz4 = 0; }
                else if (size == 2 && pg == 2) { mn4 = "fmlalb"; dsz4 = 1; ssz4 = 0; }
                else if (size == 2 && pg == 6) { mn4 = "fmlalt"; dsz4 = 1; ssz4 = 0; }
                else if (size == 0 && pg == 2) { mn4 = "fmlallbb"; dsz4 = 2; ssz4 = 0; }
                else if (size == 0 && pg == 6) { mn4 = "fmlallbt"; dsz4 = 2; ssz4 = 0; }
            } else if (opA == 5) {
                useLane = 0;
                if (size == 2 && pg <= 1) { mn4 = pg ? "fmlslt" : "fmlslb"; dsz4 = 2; ssz4 = 1; }
                else if (size == 3 && pg <= 1) { mn4 = pg ? "bfmlslt" : "bfmlslb"; dsz4 = 2; ssz4 = 1; }
                else if (size == 0 && pg == 2) { mn4 = "fmlalltb"; dsz4 = 2; ssz4 = 0; }
                else if (size == 0 && pg == 6) { mn4 = "fmlalltt"; dsz4 = 2; ssz4 = 0; }
            } else if (opA == 6) { /* fmlall by-element long */
                static const char *const FA6[4] = { "fmlallbb", "fmlallbt", "fmlalltb", "fmlalltt" };
                if (pg > 3) mn4 = NULL; else mn4 = FA6[size];
                dsz4 = 2; ssz4 = 0;
                lane4 = (((opc >> 3) & 3) << 2) | (pg & 3); rlreg = opc & 7;
            } else if (opA == 7) {
                useLane = 0;
                if (size == 1 && pg == 1) { mn4 = "bfmmla"; dsz4 = 2; ssz4 = 1; }
                else if (size == 0 && pg == 0) { mn4 = "fmmla"; dsz4 = 2; ssz4 = 0; }
                else if (size == 0 && pg == 1) { mn4 = "fmmla"; dsz4 = 2; ssz4 = 1; }
                else if (size == 1 && pg == 0) { mn4 = "fmmla"; dsz4 = 1; ssz4 = 0; }
                else if (size == 2 && pg == 1) { mn4 = "fmmla"; dsz4 = 2; ssz4 = 2; }
                else if (size == 3 && pg == 1) { mn4 = "fmmla"; dsz4 = 3; ssz4 = 3; }
            }
            if (!mn4) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            arm_zreg(z1, sizeof z1, rd, dsz4);
            arm_zreg(z2, sizeof z2, zn, ssz4);
            if (useLane) snprintf(z3, sizeof z3, "z%u.%c[%d]", (unsigned)rlreg, "bhsd"[ssz4], lane4);
            else arm_zreg(z3, sizeof z3, opc, ssz4);
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn4);
            snprintf(o->operands, sizeof o->operands, "%s, %s, %s%s", z1, z2, z3, suf);
            set_text(o); return 4;
        }
        if (size != 0 && opA <= 3) { /* FCMLA: rotation = opA*90, Rm = bits20-16 */
            mn = "fcmla"; mode = 2;
            snprintf(z3, sizeof z3, "z%u.%c", (unsigned)opc, "bhsd"[size]);
            snprintf(suf, sizeof suf, ", #%d", opA * 90);
        } else if (opA == 4) {
            switch (opc) {
            case 0: mn = "fcadd"; pair = 1; snprintf(suf, sizeof suf, ", #90"); break;
            case 1: mn = "fcadd"; pair = 1; snprintf(suf, sizeof suf, ", #270"); break;
            case 16: mn = "faddp"; pair = 1; break;
            case 20: mn = "fmaxnmp"; pair = 1; break;
            case 21: mn = "fminnmp"; pair = 1; break;
            case 22: mn = "fmaxp"; pair = 1; break;
            case 23: mn = "fminp"; pair = 1; break;
            case 24: mn = "frintn"; break;
            case 25: mn = "frinta"; break;
            case 26: mn = "fcvt"; dsz = 1; if (size < 2) mn = NULL; break;
            case 27: mn = "frecpx"; break;
            case 28: if (size == 0) { mn = "frint32z"; dsz = 2; ssz = 2; } else { mn = "scvtf"; if (size != 3) mn = NULL; dsz = 3; ssz = 2; } break;
            case 29: if (size == 0) { mn = "frint64z"; dsz = 2; ssz = 2; break; } mn = "scvtf"; dsz = size == 1 ? 1 : 2; ssz = size == 3 ? 3 : 2; break;
            case 30: mn = "fcvtzs"; if (size != 3) mn = NULL; dsz = 2; ssz = 3; break;
            case 31: mn = "fcvtzs"; dsz = size == 3 ? 3 : 2; ssz = size == 1 ? 1 : 2; break;
            default: break;
            }
            if (size == 0 && opc != 28 && opc != 29) mn = NULL;
        } else if (opA == 5) {
            if (opc == 0 || opc == 1 || opc == 2 || opc == 3 || opc == 8 || opc == 9 || opc == 10 || opc == 11) {
                int sub = opc & 7;
                psuf = (opc & 8) ? "/m" : "/z";
                if (sub == 0) { mn = "fcvtnt"; if (size != 2) mn = NULL; dsz = 1; ssz = 2; }
                else if (sub == 1) { mn = "fcvtlt"; if (size != 2) mn = NULL; dsz = 2; ssz = 1; }
                else if (sub == 3) { mn = "fcvtlt"; if (size != 3) mn = NULL; dsz = 3; ssz = 2; }
                else if (size == 0 || size == 3) { mn = size == 0 ? "fcvtxnt" : "fcvtnt"; dsz = 2; ssz = 3; }
                else if (size == 2 && sub == 2) { mn = "bfcvtnt"; dsz = 1; ssz = 2; }
            } else if (opc >= 16 && opc <= 23) {
                switch (opc) {
                case 16: mn = "faddqv"; break;
                case 20: mn = "fmaxnmqv"; break;
                case 21: mn = "fminnmqv"; break;
                case 22: mn = "fmaxqv"; break;
                case 23: mn = "fminqv"; break;
                default: break;
                }
                if (mn && size != 0) { mode = 3; snprintf(dr, sizeof dr, "v%u.%u%c", (unsigned)rd, 16u >> size, "bhsd"[size]); }
                else mn = NULL;
            } else if (opc == 24) { mn = "frintp"; if (size == 0) mn = NULL; }
            else if (opc == 26) { mn = "fcvt"; dsz = size; ssz = 1; if (size < 2) mn = NULL; }
            else if (opc == 27) { mn = "fsqrt"; if (size == 0) mn = NULL; }
            else if (opc == 28) { if (size == 0) { mn = "frint32x"; dsz = 2; ssz = 2; } else if (size == 3) { mn = "ucvtf"; dsz = 3; ssz = 2; } }
            else if (opc == 29) { if (size == 0) { mn = "frint64x"; dsz = 2; ssz = 2; } else { mn = "ucvtf"; dsz = size == 1 ? 1 : 2; ssz = size == 3 ? 3 : 2; } }
            else if (opc == 30) { if (size == 0) { mn = "flogb"; dsz = 1; ssz = 1; } else if (size == 3) { mn = "fcvtzu"; dsz = 2; ssz = 3; } }
            else if (opc == 31) { mn = "fcvtzu"; if (size == 0) mn = NULL; dsz = size == 3 ? 3 : 2; ssz = size == 1 ? 1 : 2; }
        } else if (opA == 6) {
            if (opc == 24) { mn = "frintm"; if (size == 0) mn = NULL; }
            else if (opc == 25) { mn = "frintx"; if (size == 0) mn = NULL; }
            else if (opc == 26) { if (size == 0) { mn = "fcvtx"; dsz = 2; ssz = 3; } else if (size == 2) { mn = "bfcvt"; dsz = 1; ssz = 2; } else if (size == 3) { mn = "fcvt"; dsz = 2; ssz = 3; } }
            else if (opc == 28) { if (size == 0) { mn = "frint32z"; dsz = 3; ssz = 3; } else if (size == 1) mn = "scvtf"; }
            else if (opc == 29) { if (size == 0) { mn = "frint64z"; dsz = 3; ssz = 3; } else if (size == 1) { mn = "scvtf"; dsz = 1; ssz = 3; } else if (size == 3) { mn = "scvtf"; dsz = 3; ssz = 3; } }
            else if (opc == 30) { if (size == 0) { mn = "flogb"; dsz = 2; ssz = 2; } else if (size == 1) mn = "fcvtzs"; }
            else if (opc == 31) { if (size == 1) { mn = "fcvtzs"; dsz = 3; ssz = 1; } else if (size == 3) mn = "fcvtzs"; }
        } else if (opA == 7) {
            if (opc == 24) { mn = "frintz"; if (size == 0) mn = NULL; }
            else if (opc == 25) { mn = "frinti"; if (size == 0) mn = NULL; }
            else if (opc == 26) { mn = "fcvt"; if (size != 3) mn = NULL; dsz = 3; ssz = 2; }
            else if (opc == 28) { if (size == 0) { mn = "frint32x"; dsz = 3; ssz = 3; } else if (size == 1) mn = "ucvtf"; }
            else if (opc == 29) { if (size == 0) { mn = "frint64x"; dsz = 3; ssz = 3; } else if (size == 1) { mn = "ucvtf"; dsz = 1; ssz = 3; } else if (size == 3) mn = "ucvtf"; }
            else if (opc == 30) { if (size == 0) { mn = "flogb"; dsz = 3; ssz = 3; } else if (size == 1) mn = "fcvtzu"; }
            else if (opc == 31) { if (size == 1) { mn = "fcvtzu"; dsz = 3; ssz = 1; } else if (size == 3) mn = "fcvtzu"; }
        }
        if (!mn) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        arm_preg(pb, sizeof pb, pg);
        arm_zreg(z1, sizeof z1, rd, dsz);
        arm_zreg(z2, sizeof z2, zn, ssz);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mn);
        if (mode == 2) snprintf(o->operands, sizeof o->operands, "%s, %s/m, %s, %s%s", z1, pb, z2, z3, suf);
        else if (mode == 3) snprintf(o->operands, sizeof o->operands, "%s, %s, %s", dr, pb, z2);
        else if (pair) snprintf(o->operands, sizeof o->operands, "%s, %s/m, %s, %s%s", z1, pb, z1, z2, suf);
        else snprintf(o->operands, sizeof o->operands, "%s, %s%s, %s", z1, pb, psuf, z2);
        set_text(o); return 4;
    }
    if ((w & 0xFFFFF8FFu) == 0xD503407Fu && ((w >> 9) & 3u) != 0u) { /* SME SMSTART/SMSTOP */
        int sel = (w >> 9) & 3;
        const char *suf = sel == 1 ? "sm" : sel == 2 ? "za" : "";
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", ((w >> 8) & 1u) ? "smstart" : "smstop");
        snprintf(o->operands, sizeof o->operands, "%s", suf);
        set_text(o); return 4;
    }
    if (((w >> 22) & 0x3FFu) == 0x355u) { /* MRRS/MSRR + SYSP/TLBI pair forms */
        int L = (int)((w >> 21) & 1u), op0 = (int)((w >> 19) & 3u), op1 = (int)((w >> 16) & 7u);
        int CRn = (int)((w >> 12) & 15u), CRm = (int)((w >> 8) & 15u), op2 = (int)((w >> 5) & 7u), Rt = (int)(w & 31u);
        char g1[8], g2[8];
        if ((Rt & 1) && Rt != 31) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        arm_reg(g1, sizeof g1, 1, Rt, false);
        if (Rt == 31) snprintf(g2, sizeof g2, "xzr");
        else arm_reg(g2, sizeof g2, 1, Rt + 1, false);
        if (!L && op0 == 1) { /* SYSP / TLBI */
            unsigned senc = (w >> 5) & 0xFFFFu;
            size_t si;
            int found = 0;
            for (si = 0; si < sizeof ARM_SYSOP_NAMES / sizeof ARM_SYSOP_NAMES[0]; si++) {
                if (ARM_SYSOP_NAMES[si].enc == senc) {
                    const char *tx = ARM_SYSOP_NAMES[si].text;
                    const char *sp = strchr(tx, ' ');
                    if (sp && strncmp(tx, "tlbi ", 5) == 0) { /* only TLBI pair forms are named in SYSP; *nxs ops stay generic */
                        size_t ol = strlen(sp + 1);
                        if (!(ol >= 3 && strcmp(sp + 1 + ol - 3, "nxs") == 0)) {
                            snprintf(o->mnemonic, sizeof o->mnemonic, "tlbip");
                            snprintf(o->operands, sizeof o->operands, "%s, %s, %s", sp + 1, g1, g2);
                            found = 1;
                        }
                    }
                    break;
                }
                if (ARM_SYSOP_NAMES[si].enc > senc) break;
            }
            if (!found) {
                snprintf(o->mnemonic, sizeof o->mnemonic, "sysp");
                if (Rt == 31) snprintf(o->operands, sizeof o->operands, "#0x%x, c%u, c%u, #0x%x", (unsigned)op1, (unsigned)CRn, (unsigned)CRm, (unsigned)op2);
                else snprintf(o->operands, sizeof o->operands, "#0x%x, c%u, c%u, #0x%x, %s, %s", (unsigned)op1, (unsigned)CRn, (unsigned)CRm, (unsigned)op2, g1, g2);
            }
        } else { /* MRRS / MSRR */
            if (Rt & 1) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            unsigned enc = (w >> 5) & 0xFFFFu;
            const char *nm = arm_sysreg_name(enc, L != 0);
            char nb[32];
            if (!nm) {
                snprintf(nb, sizeof nb, "S%u_%u_C%u_C%u_%u", (unsigned)op0, (unsigned)op1, (unsigned)CRn, (unsigned)CRm, (unsigned)op2);
                nm = nb;
            }
            if (L) {
                snprintf(o->mnemonic, sizeof o->mnemonic, "mrrs");
                snprintf(o->operands, sizeof o->operands, "%s, %s, %s", g1, g2, nm);
            } else {
                snprintf(o->mnemonic, sizeof o->mnemonic, "msrr");
                snprintf(o->operands, sizeof o->operands, "%s, %s, %s", nm, g1, g2);
            }
        }
        set_text(o); return 4;
    }
    if (((w >> 22) & 0x3FFu) == 0x356u) { /* TCHANGEF/TCHANGEB: sel bits20-16 (b=4, imm=16, nb=2) */
        unsigned sel = (w >> 16) & 31u;
        char g1[8], g2[8];
        if (((w >> 21) & 1u) || (sel & 9u) || ((sel & 16u) ? ((w >> 12) & 15u) : ((w >> 10) & 63u))) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        arm_reg(g1, sizeof g1, 1, (int)(w & 31u), false);
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", (sel & 4u) ? "tchangeb" : "tchangef");
        if (sel & 16u) {
            snprintf(o->operands, sizeof o->operands, "%s, #0x%x%s", g1, (unsigned)((w >> 5) & 127u), (sel & 2u) ? ", nb" : "");
        } else {
            arm_reg(g2, sizeof g2, 1, (int)((w >> 5) & 31u), false);
            snprintf(o->operands, sizeof o->operands, "%s, %s%s", g1, g2, (sel & 2u) ? ", nb" : "");
        }
        set_text(o); return 4;
    }
    if (((w >> 22) & 0x3FFu) == 0x354u) { /* system: HINT/barriers/MSR-imm aliases/SYS/SYSL */
        int L = (int)((w >> 21) & 1u), op0 = (int)((w >> 19) & 3u), op1 = (int)((w >> 16) & 7u);
        int CRn = (int)((w >> 12) & 15u), CRm = (int)((w >> 8) & 15u), op2 = (int)((w >> 5) & 7u), Rt = (int)(w & 31u);
        int handled = 0;
        if (op0 == 1) { /* SYS / SYSL */
            char gb[16];
            arm_reg(gb, sizeof gb, 1, Rt, false);
            if (L) {
                snprintf(o->mnemonic, sizeof o->mnemonic, "sysl");
                snprintf(o->operands, sizeof o->operands, "%s, #0x%x, c%u, c%u, #0x%x", gb, (unsigned)op1, (unsigned)CRn, (unsigned)CRm, (unsigned)op2);
            } else {
                unsigned senc = (w >> 5) & 0xFFFFu;
                size_t si;
                int found = 0;
                for (si = 0; si < sizeof ARM_SYSOP_NAMES / sizeof ARM_SYSOP_NAMES[0]; si++) {
                    if (ARM_SYSOP_NAMES[si].enc == senc) {
                        const char *sp = strchr(ARM_SYSOP_NAMES[si].text, ' ');
                        size_t ml = sp ? (size_t)(sp - ARM_SYSOP_NAMES[si].text) : strlen(ARM_SYSOP_NAMES[si].text);
                        snprintf(o->mnemonic, sizeof o->mnemonic, "%.*s", (int)ml, ARM_SYSOP_NAMES[si].text);
                        if (ARM_SYSOP_NAMES[si].has_reg && ARM_SYSOP_NAMES[si].sep == ',' && sp) snprintf(o->operands, sizeof o->operands, "%s, %s", sp + 1, gb);
                        else if (ARM_SYSOP_NAMES[si].has_reg) snprintf(o->operands, sizeof o->operands, "%s", gb);
                        else snprintf(o->operands, sizeof o->operands, "%s", sp ? sp + 1 : "");
                        found = 1;
                        break;
                    }
                    if (ARM_SYSOP_NAMES[si].enc > senc) break;
                }
                if (found) { set_text(o); return 4; }
                snprintf(o->mnemonic, sizeof o->mnemonic, "sys");
                if (Rt == 31) snprintf(o->operands, sizeof o->operands, "#0x%x, c%u, c%u, #0x%x", (unsigned)op1, (unsigned)CRn, (unsigned)CRm, (unsigned)op2);
                else snprintf(o->operands, sizeof o->operands, "#0x%x, c%u, c%u, #0x%x, %s", (unsigned)op1, (unsigned)CRn, (unsigned)CRm, (unsigned)op2, gb);
            }
            set_text(o); return 4;
        }
        if (!L && Rt == 31 && op0 == 0) {
            if (op1 == 3 && CRn == 2) { /* HINT */
                static const char *const HN[7] = {"nop", "yield", "wfe", "wfi", "sev", "sevl", "dgh"};
                int imm7 = (CRm << 3) | op2;
                if (imm7 == 20) snprintf(o->mnemonic, sizeof o->mnemonic, "csdb");
                else if (imm7 < 7) snprintf(o->mnemonic, sizeof o->mnemonic, "%s", HN[imm7]);
                else if (imm7 == 7) snprintf(o->mnemonic, sizeof o->mnemonic, "xpaclri");
                else if (imm7 == 8) snprintf(o->mnemonic, sizeof o->mnemonic, "pacia1716");
                else if (imm7 == 10) snprintf(o->mnemonic, sizeof o->mnemonic, "pacib1716");
                else if (imm7 == 12) snprintf(o->mnemonic, sizeof o->mnemonic, "autia1716");
                else if (imm7 == 14) snprintf(o->mnemonic, sizeof o->mnemonic, "autib1716");
                else if (imm7 == 16) snprintf(o->mnemonic, sizeof o->mnemonic, "esb");
                else if (imm7 == 17) { snprintf(o->mnemonic, sizeof o->mnemonic, "psb"); snprintf(o->operands, sizeof o->operands, "csync"); }
                else if (imm7 == 18) { snprintf(o->mnemonic, sizeof o->mnemonic, "tsb"); snprintf(o->operands, sizeof o->operands, "csync"); }
                else if (imm7 == 19) { snprintf(o->mnemonic, sizeof o->mnemonic, "gcsb"); snprintf(o->operands, sizeof o->operands, "dsync"); }
                else if (imm7 == 22) snprintf(o->mnemonic, sizeof o->mnemonic, "clrbhb");
                else if (imm7 >= 24 && imm7 <= 31) {
                    static const char *const PA[8] = {"paciaz", "paciasp", "pacibz", "pacibsp", "autiaz", "autiasp", "autibz", "autibsp"};
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", PA[imm7 - 24]);
                }
                else if (imm7 == 32) { snprintf(o->mnemonic, sizeof o->mnemonic, "bti"); snprintf(o->operands, sizeof o->operands, "r"); }
                else if (imm7 == 34) { snprintf(o->mnemonic, sizeof o->mnemonic, "bti"); snprintf(o->operands, sizeof o->operands, "c"); }
                else if (imm7 == 36) { snprintf(o->mnemonic, sizeof o->mnemonic, "bti"); snprintf(o->operands, sizeof o->operands, "j"); }
                else if (imm7 == 38) { snprintf(o->mnemonic, sizeof o->mnemonic, "bti"); snprintf(o->operands, sizeof o->operands, "jc"); }
                else if (imm7 == 39) snprintf(o->mnemonic, sizeof o->mnemonic, "pacm");
                else if (imm7 == 40) { snprintf(o->mnemonic, sizeof o->mnemonic, "chkfeat"); snprintf(o->operands, sizeof o->operands, "x16"); }
                else {
                    int dec_imm = imm7 == 40;
                    snprintf(o->mnemonic, sizeof o->mnemonic, "hint");
                    if (dec_imm) snprintf(o->operands, sizeof o->operands, "#%u", (unsigned)imm7);
                    else snprintf(o->operands, sizeof o->operands, "#0x%x", (unsigned)imm7);
                }
                handled = 1;
            } else if (op1 == 3 && CRn == 3 && (op2 == 2 || op2 == 4 || op2 == 5 || op2 == 6)) { /* barriers */
                static const char *const BO[16] = {NULL, "oshld", "oshst", "osh", NULL, "nshld", "nshst", "nsh", NULL, "ishld", "ishst", "ish", NULL, "ld", "st", "sy"};
                if (op2 == 2) {
                    snprintf(o->mnemonic, sizeof o->mnemonic, "clrex");
                    if (CRm != 15) snprintf(o->operands, sizeof o->operands, "#0x%x", (unsigned)CRm);
                } else if (op2 == 4 && CRm == 0) snprintf(o->mnemonic, sizeof o->mnemonic, "ssbb");
                else if (op2 == 4 && CRm == 4) snprintf(o->mnemonic, sizeof o->mnemonic, "pssbb");
                else if (op2 == 6) {
                    snprintf(o->mnemonic, sizeof o->mnemonic, "isb");
                    if (CRm != 15) snprintf(o->operands, sizeof o->operands, "#%u", (unsigned)CRm);
                } else {
                    snprintf(o->mnemonic, sizeof o->mnemonic, "%s", op2 == 4 ? "dsb" : "dmb");
                    if (BO[CRm]) snprintf(o->operands, sizeof o->operands, "%s", BO[CRm]);
                    else snprintf(o->operands, sizeof o->operands, "#%u", (unsigned)CRm);
                }
                handled = 1;
            } else if (CRn == 4 && ((op1 == 3 && (op2 == 6 || op2 == 7)) || (op1 == 0 && op2 == 5))) { /* MSR-immediate aliases */
                snprintf(o->mnemonic, sizeof o->mnemonic, "msr");
                snprintf(o->operands, sizeof o->operands, "%s, #0x%x", op1 == 3 ? (op2 == 6 ? "DAIFSet" : "DAIFClr") : "SPSel", (unsigned)CRm);
                handled = 1;
            } else if (CRn == 4 && op1 == 1 && op2 == 0 && (CRm == 2 || CRm == 3)) { /* MSR PM */
                snprintf(o->mnemonic, sizeof o->mnemonic, "msr");
                snprintf(o->operands, sizeof o->operands, "PM, #0x%x", (unsigned)(CRm - 2));
                handled = 1;
            }
        }
        if (handled) { set_text(o); return 4; }
    }
    if (((w >> 22) & 0x3FFu) == 0x354u && ((w >> 19) & 3u) != 1u) { /* MRS/MSR (register) */
        unsigned enc = (w >> 5) & 0xFFFFu;
        const char *nm = arm_sysreg_name(enc, ((w >> 21) & 1u) != 0u);
        char nb[32], gb[16];
        arm_reg(gb, sizeof gb, 1, (int)(w & 31u), false);
        if (!nm) {
            snprintf(nb, sizeof nb, "S%u_%u_C%u_C%u_%u", (w >> 19) & 3u, (w >> 16) & 7u, (w >> 12) & 15u, (w >> 8) & 15u, (w >> 5) & 7u);
            nm = nb;
        }
        if (((w >> 21) & 1u)) {
            snprintf(o->mnemonic, sizeof o->mnemonic, "mrs");
            snprintf(o->operands, sizeof o->operands, "%s, %s", gb, nm);
        } else {
            snprintf(o->mnemonic, sizeof o->mnemonic, "msr");
            snprintf(o->operands, sizeof o->operands, "%s, %s", nm, gb);
        }
        set_text(o); return 4;
    }
    if (w == 0xC0480001u) { /* SME ZERO {zt0} */
        snprintf(o->mnemonic, sizeof o->mnemonic, "zero");
        snprintf(o->operands, sizeof o->operands, "{ zt0 }");
        set_text(o); return 4;
    }
    if (((w >> 24) & 0xFFu) == 0xC0u && ((w >> 20) & 0xFu) == 0u && ((w >> 19) & 1u) == 1u) { /* SME ZERO {za...} / za.d slice(s) */
        if (((w >> 18) & 1u) == 0u) { /* mask form: bits18-9 zero */
            int m = (int)(w & 0xFFu), hi = (m >> 4) & 15, lo = m & 15, i;
            char list[64];
            if (((w >> 8) & 0x3FFu) != 0u) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            list[0] = '\0';
            snprintf(o->mnemonic, sizeof o->mnemonic, "zero");
            if (m == 0) snprintf(o->operands, sizeof o->operands, "{}");
            else if (m == 0xFF) snprintf(o->operands, sizeof o->operands, "{za}");
            else if (hi == lo) { /* .s, or .h when lo is alternating 0101/1010 */
                int hsuf = (lo == 5 || lo == 10);
                int tiles = hsuf ? (lo & 3) : lo;
                for (i = 0; i < 4; i++) if (tiles & (1 << i)) { char t[16]; snprintf(t, sizeof t, "%sza%d.%c", list[0] ? "," : "", i, hsuf ? 'h' : 's'); strncat(list, t, sizeof list - strlen(list) - 1); }
                snprintf(o->operands, sizeof o->operands, "{%s}", list);
            } else {
                for (i = 0; i < 8; i++) if (m & (1 << i)) { char t[16]; snprintf(t, sizeof t, "%sza%d.d", list[0] ? ", " : "", i); strncat(list, t, sizeof list - strlen(list) - 1); }
                snprintf(o->operands, sizeof o->operands, "{%s}", list);
            }
        } else { /* slice form: bit17 span4, bit16 range+vgx, bit15 mode, bits14-13 Wm-8, imm bits2-0 */
            int s4 = (int)((w >> 17) & 1u), r = (int)((w >> 16) & 1u), md = (int)((w >> 15) & 1u);
            int wm = 8 + (int)((w >> 13) & 3u), imm = (int)(w & 7u), span = s4 ? 4 : 2, base = imm * span;
            if (((w >> 3) & 0x3FFu) != 0u) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            snprintf(o->mnemonic, sizeof o->mnemonic, "zero");
            if (!r && !md) snprintf(o->operands, sizeof o->operands, "za.d[w%u, %d, vgx%d]", (unsigned)wm, imm, s4 ? 4 : 2);
            else if (!r && md) {
                if (s4 && imm > 3) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                snprintf(o->operands, sizeof o->operands, "za.d[w%u, 0x%x:0x%x]", (unsigned)wm, base, base + span - 1);
            } else {
                if (base + span > 8) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
                snprintf(o->operands, sizeof o->operands, "za.d[w%u, 0x%x:0x%x, vgx%d]", (unsigned)wm, base, base + span - 1, md ? 4 : 2);
            }
        }
        set_text(o); return 4;
    }
    if (((w >> 24) & 0xFFu) == 0x80u || ((w >> 24) & 0xFFu) == 0x81u ||
        ((((w >> 24) & 0xFFu) == 0xA0u || ((w >> 24) & 0xFFu) == 0xA1u) && ((w >> 22) & 3u) >= 2u)) { /* SME MOPA blocks 80/81/A0/A1 */
        int top = (int)((w >> 24) & 0xFFu);
        int form = (int)((w >> 22) & 3u), sel = (int)((w >> 21) & 1u), b15 = (int)((w >> 15) & 1u), b3 = (int)((w >> 3) & 1u), b4 = (int)((w >> 4) & 1u);
        const char *base = NULL;
        char accs = 's', els = 's', mnb[16];
        int is4a = 0, istm = 0, bad = 0, neglock = 0;
        unsigned zaidx;
        if (top == 0x80) {
            if (form == 0) { is4a = 1;
                if (!b15) { base = "fmop4a"; els = sel ? 'b' : 's'; if (sel && b3) accs = 'h'; if (!sel && b3) bad = 1; if (sel) neglock = 1; }
                else { base = sel ? "sumop4a" : "smop4a"; els = b3 ? 'h' : 'b'; if (sel && b3) bad = 1; }
            } else if (form == 1) { istm = 1;
                if (!b15) { base = "ftmopa"; els = sel ? 'b' : 's'; if (sel && b3) accs = 'h'; if (!sel && b3) bad = 1; }
                else { base = sel ? "sutmopa" : "stmopa"; els = b3 ? 'h' : 'b'; if (sel && b3) bad = 1; }
            } else if (form == 2) {
                base = (!sel && b3) ? "bmopa" : "fmopa"; els = sel ? 'b' : 's'; if (sel && b3) accs = 'h'; if (sel) neglock = 1;
            } else { /* form 3 */
                if (sel) bad = 1;
                accs = 'd'; els = 'd';
                if (b3) { is4a = 1; base = "fmop4a"; } else base = "fmopa";
            }
        } else if (top == 0x81) {
            if (form == 3) bad = 1;
            else if (form == 0) { is4a = 1;
                if (!b15) { base = (sel ^ b3) ? "fmop4a" : "bfmop4a"; els = 'h'; accs = b3 ? 'h' : 's'; }
                else { if (sel && b3) bad = 1; base = (sel || b3) ? "umop4a" : "usmop4a"; els = b3 ? 'h' : 'b'; }
            } else if (form == 1) { istm = 1;
                if (!b15) { base = (sel ^ b3) ? "ftmopa" : "bftmopa"; els = 'h'; accs = b3 ? 'h' : 's'; }
                else { if (sel && b3) bad = 1; base = (sel ^ b3) ? "utmopa" : "ustmopa"; els = b3 ? 'h' : 'b'; }
            } else { base = (sel ^ b3) ? "fmopa" : "bfmopa"; els = 'h'; accs = b3 ? 'h' : 's'; }
        } else if (top == 0xA0) {
            if (form == 2) { if (sel && b3) bad = 1; base = sel ? "sumopa" : "smopa"; els = sel ? 'b' : (b3 ? 'h' : 'b'); }
            else { accs = 'd'; els = 'h'; if (b3) { is4a = 1; base = sel ? "sumop4a" : "smop4a"; } else base = sel ? "sumopa" : "smopa"; }
        } else { /* 0xA1 */
            if (form == 2) { if (sel && b3) bad = 1; base = (sel || b3) ? "umopa" : "usmopa"; els = b3 ? 'h' : 'b'; }
            else { accs = 'd'; els = 'h'; if (b3) { is4a = 1; base = sel ? "umop4a" : "usmop4a"; } else base = sel ? "umopa" : "usmopa"; }
        }
        zaidx = accs == 'd' ? (w & 7u) : (w & 3u);
        if (accs == 'h' && zaidx > 1) bad = 1;
        if (accs != 'd' && ((w >> 2) & 1u)) bad = 1;
        if (neglock && b4) bad = 1;
        if (is4a && (((w >> 10) & 0x1Fu) || ((w >> 16) & 1u) || ((w >> 5) & 1u))) bad = 1;
        if (istm && ((w >> 13) & 3u)) bad = 1;
        if (bad || !base) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        snprintf(mnb, sizeof mnb, "%s", base);
        if (!istm && b4) mnb[strlen(mnb) - 1] = 's';
        snprintf(o->mnemonic, sizeof o->mnemonic, "%s", mnb);
        if (istm) {
            unsigned znp = ((w >> 6) & 15u) << 1, zt = 20u + (((w >> 12) & 1u) << 3) + (((w >> 11) & 1u) << 1) + ((w >> 10) & 1u);
            snprintf(o->operands, sizeof o->operands, "za%u.%c, { z%u.%c, z%u.%c }, z%u.%c, z%u[%u]",
                     zaidx, accs, znp, els, znp + 1, els, (w >> 16) & 31u, els, zt, (w >> 4) & 3u);
        } else if (is4a) {
            unsigned zn = ((w >> 6) & 7u) << 1, zm = 16u | (((w >> 17) & 7u) << 1);
            char nb1[24], nb2[24];
            if ((w >> 9) & 1u) snprintf(nb1, sizeof nb1, "{ z%u.%c, z%u.%c }", zn, els, zn + 1, els);
            else snprintf(nb1, sizeof nb1, "z%u.%c", zn, els);
            if ((w >> 20) & 1u) snprintf(nb2, sizeof nb2, "{ z%u.%c, z%u.%c }", zm, els, zm + 1, els);
            else snprintf(nb2, sizeof nb2, "z%u.%c", zm, els);
            snprintf(o->operands, sizeof o->operands, "za%u.%c, %s, %s", zaidx, accs, nb1, nb2);
        } else {
            snprintf(o->operands, sizeof o->operands, "za%u.%c, p%u/m, p%u/m, z%u.%c, z%u.%c",
                     zaidx, accs, (w >> 10) & 7u, (w >> 13) & 7u, (w >> 5) & 31u, els, (w >> 16) & 31u, els);
        }
        set_text(o); return 4;
    }
    if (((w >> 24) & 0xFFu) == 0xCEu) { /* crypto: eor3/bcax/sm3/xar/sha512/sm4 */
        int op3 = (w >> 21) & 7, b15 = (w >> 15) & 1, opc6 = (w >> 10) & 63;
        int rd2 = (int)(w & 31u), rn2 = (int)((w >> 5) & 31u), rm2 = (int)((w >> 16) & 31u), ra = (int)((w >> 10) & 31u);
        if (op3 <= 1) {
            if (b15) { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", op3 ? "bcax.16b" : "eor3.16b");
            snprintf(o->operands, sizeof o->operands, "v%u, v%u, v%u, v%u", (unsigned)rd2, (unsigned)rn2, (unsigned)rm2, (unsigned)ra);
        } else if (op3 == 2 && !b15) {
            snprintf(o->mnemonic, sizeof o->mnemonic, "sm3ss1.4s");
            snprintf(o->operands, sizeof o->operands, "v%u, v%u, v%u, v%u", (unsigned)rd2, (unsigned)rn2, (unsigned)rm2, (unsigned)ra);
        } else if (op3 == 2 && ((w >> 14) & 3u) == 2u) { /* sm3tt1a/1b/2a/2b lane forms */
            static const char *const TT[4] = {"sm3tt1a.4s", "sm3tt1b.4s", "sm3tt2a.4s", "sm3tt2b.4s"};
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", TT[ra & 3]);
            snprintf(o->operands, sizeof o->operands, "v%u, v%u, v%u[%u]", (unsigned)rd2, (unsigned)rn2, (unsigned)rm2, (unsigned)((w >> 12) & 3u));
        } else if (op3 == 4) { /* xar */
            snprintf(o->mnemonic, sizeof o->mnemonic, "xar.2d");
            snprintf(o->operands, sizeof o->operands, "v%u, v%u, v%u, #0x%x", (unsigned)rd2, (unsigned)rn2, (unsigned)rm2, (unsigned)opc6);
        } else if (op3 == 3) { /* two-reg forms */
            static const char *const T2[3] = {"sha512h.2d", "sha512h2.2d", "sha512su1.2d"};
            static const char *const T3[3] = {"sm3partw1.4s", "sm3partw2.4s", "sm4ekey.4s"};
            if (opc6 >= 0x20 && opc6 <= 0x23) {
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", opc6 == 0x23 ? "rax1.2d" : T2[opc6 - 0x20]);
                if (opc6 <= 0x21) snprintf(o->operands, sizeof o->operands, "q%u, q%u, v%u", (unsigned)rd2, (unsigned)rn2, (unsigned)rm2);
                else snprintf(o->operands, sizeof o->operands, "v%u, v%u, v%u", (unsigned)rd2, (unsigned)rn2, (unsigned)rm2);
            } else if (opc6 >= 0x30 && opc6 <= 0x32) {
                snprintf(o->mnemonic, sizeof o->mnemonic, "%s", T3[opc6 - 0x30]);
                snprintf(o->operands, sizeof o->operands, "v%u, v%u, v%u", (unsigned)rd2, (unsigned)rn2, (unsigned)rm2);
            } else { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        } else if (op3 == 6 && rm2 == 0 && (opc6 == 0x20 || opc6 == 0x21)) {
            snprintf(o->mnemonic, sizeof o->mnemonic, "%s", opc6 == 0x20 ? "sha512su0.2d" : "sm4e.4s");
            snprintf(o->operands, sizeof o->operands, "v%u, v%u", (unsigned)rd2, (unsigned)rn2);
        } else { o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4; }
        set_text(o); return 4;
    }
    if (((w >> 23) & 0x3Fu) == 0x27u && ((w >> 29) & 3u) == 0u && ((w >> 21) & 1u) == 0u) { /* extr */
        int sf = (w >> 31) & 1, rm = (w >> 16) & 31, imms = (w >> 10) & 63;
        int Nn = sf ? 64 : 32, N = (w >> 22) & 1;
        if (N != sf || imms >= Nn) {
            o->valid = false; snprintf(o->mnemonic, sizeof o->mnemonic, ".word"); snprintf(o->operands, sizeof o->operands, "0x%08x", w); set_text(o); return 4;
        }
        arm_reg(b1, sizeof b1, sf, rd, false);
        arm_reg(b2, sizeof b2, sf, rn, false);
        arm_reg(b3, sizeof b3, sf, rm, false);
        if (rn == rm) {
            snprintf(o->mnemonic, sizeof o->mnemonic, "ror");
            snprintf(o->operands, sizeof o->operands, "%s, %s, #0x%x", b1, b2, imms);
        } else {
            snprintf(o->mnemonic, sizeof o->mnemonic, "extr");
            snprintf(o->operands, sizeof o->operands, "%s, %s, %s, #0x%x", b1, b2, b3, imms);
        }
        set_text(o); return 4;
    }
    o->valid = false;
    snprintf(o->mnemonic, sizeof o->mnemonic, ".word");
    snprintf(o->operands, sizeof o->operands, "0x%08x", w);
    set_text(o);
    return 4;
}

int disasm_at_arch(const uint8_t *data, size_t len, size_t off, uint64_t va,
                   BinArch arch, Insn *out) {
    if (!out) return 0;
    memset(out, 0, sizeof *out);
    if (!data || off >= len) { fallback_db(out, data ? data : (const uint8_t *)"", len, off); return out->len; }
    if (arch == ARCH_ARM64 || arch == ARCH_ARM) return decode_arm64(data, len, off, va, out);
    return decode_x86(data, len, off, va, out);
}
int disasm_at(const BinaryFile *b, size_t off, uint64_t va, Insn *out) {
    if (!b || !b->data) { if (out) fallback_db(out, (const uint8_t *)"", 0, 0); return 0; }
    return disasm_at_arch(b->data, b->len, off, va, b->arch, out);
}
int disasm_at_off(const BinaryFile *b, size_t off, Insn *out) {
    uint64_t va = 0;
    if (!b || !out) return 0;
    if (!binary_off_to_va(b, off, &va)) va = (uint64_t)off;
    return disasm_at(b, off, va, out);
}
