/* scalpel_deobf.c - deobfuscation pass. See scalpel_deobf.h.
   Streaming linear sweeps with a small instruction ring for stub/hash/
   junk detection, byte scans for stack strings and XOR runs, and CFG
   reuse for flattening recovery. First-party C99. */
#include "scalpel_deobf.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

/* ---------------- growable result vectors (geometric growth) ---------------- */
static bool push_str(DeobfResults *r, const DecodedString *s) {
    DecodedString *na;
    int nc;
    if (r->nstrs >= 8192) return true; /* cap: enough for triage */
    if (r->nstrs < r->str_cap) { r->strs[r->nstrs++] = *s; return true; }
    nc = r->str_cap ? r->str_cap * 2 : 64;
    na = (DecodedString *)realloc(r->strs, (size_t)nc * sizeof(DecodedString));
    if (!na) return false;
    r->strs = na;
    r->str_cap = nc;
    r->strs[r->nstrs++] = *s;
    return true;
}
static bool push_ann(DeobfResults *r, const DeobfAnnot *a) {
    DeobfAnnot *na;
    int nc;
    if (r->nannots >= 65536) return true;
    if (r->nannots < r->annot_cap) { r->annots[r->nannots++] = *a; return true; }
    nc = r->annot_cap ? r->annot_cap * 2 : 256;
    na = (DeobfAnnot *)realloc(r->annots, (size_t)nc * sizeof(DeobfAnnot));
    if (!na) return false;
    r->annots = na;
    r->annot_cap = nc;
    r->annots[r->nannots++] = *a;
    return true;
}
static void add_ann(DeobfResults *r, size_t off, uint64_t va, int kind, const char *note) {
    DeobfAnnot a;
    memset(&a, 0, sizeof a);
    a.off = off; a.va = va; a.kind = kind;
    snprintf(a.note, sizeof a.note, "%s", note);
    push_ann(r, &a);
}
static bool push_hash(DeobfResults *r, uint32_t v, size_t off, int algo, const char *resolved) {
    ApiHash *na;
    int i, nc;
    for (i = 0; i < r->nhashes; i++)
        if (r->hashes[i].hash == v && r->hashes[i].algo == algo) return true;
    if (r->nhashes >= 4096) return true;
    if (r->nhashes >= r->hash_cap) {
        nc = r->hash_cap ? r->hash_cap * 2 : 64;
        na = (ApiHash *)realloc(r->hashes, (size_t)nc * sizeof(ApiHash));
        if (!na) return false;
        r->hashes = na;
        r->hash_cap = nc;
    }
    memset(&r->hashes[r->nhashes], 0, sizeof(ApiHash));
    r->hashes[r->nhashes].hash = v;
    r->hashes[r->nhashes].off = off;
    r->hashes[r->nhashes].algo = algo;
    snprintf(r->hashes[r->nhashes].resolved, sizeof r->hashes[0].resolved, "%s", resolved ? resolved : "");
    r->nhashes++;
    return true;
}

/* ---------------- API hash algorithms + dictionary ---------------- */
static uint32_t hash_bytes_ror13(const uint8_t *s, size_t n) {
    uint32_t h = 0;
    size_t i;
    for (i = 0; i < n; i++) {
        h = (h >> 13) | (h << 19);
        h += s[i];
    }
    return h;
}
static uint32_t hash_bytes_crc32(const uint8_t *s, size_t n) {
    uint32_t crc = 0xFFFFFFFFu;
    size_t i;
    int k;
    for (i = 0; i < n; i++) {
        crc ^= s[i];
        for (k = 0; k < 8; k++)
            crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)-(int32_t)(crc & 1u));
    }
    return crc ^ 0xFFFFFFFFu;
}
static uint32_t hash_bytes_djb2(const uint8_t *s, size_t n) {
    uint32_t h = 5381;
    size_t i;
    for (i = 0; i < n; i++) h = h * 33u + s[i];
    return h;
}
static uint32_t hash_bytes_fnv1a(const uint8_t *s, size_t n) {
    uint32_t h = 2166136261u;
    size_t i;
    for (i = 0; i < n; i++) {
        h ^= s[i];
        h *= 16777619u;
    }
    return h;
}
uint32_t deobf_hash_ror13(const char *s) { return s ? hash_bytes_ror13((const uint8_t *)s, strlen(s)) : 0; }
uint32_t deobf_hash_crc32(const char *s) { return s ? hash_bytes_crc32((const uint8_t *)s, strlen(s)) : 0; }
uint32_t deobf_hash_djb2(const char *s) { return s ? hash_bytes_djb2((const uint8_t *)s, strlen(s)) : 0; }
uint32_t deobf_hash_fnv1a(const char *s) { return s ? hash_bytes_fnv1a((const uint8_t *)s, strlen(s)) : 0; }

static const char *const API_DICT[] = {
    "ExitProcess","CreateFileA","CreateFileW","ReadFile","WriteFile","CloseHandle",
    "VirtualAlloc","VirtualProtect","VirtualQuery","LoadLibraryA","LoadLibraryW",
    "GetProcAddress","GetModuleHandleA","GetModuleHandleW","Sleep","GetTickCount",
    "GetTickCount64","IsDebuggerPresent","CheckRemoteDebuggerPresent","OpenProcess",
    "TerminateProcess","CreateProcessA","CreateProcessW","WinExec","ShellExecuteA",
    "ShellExecuteW","MessageBoxA","MessageBoxW","GetCommandLineA","GetCommandLineW",
    "GetEnvironmentVariableA","GetEnvironmentVariableW","WSAStartup","socket",
    "connect","send","recv","closesocket","WSASocketA","InternetOpenA",
    "InternetConnectA","URLDownloadToFileA","RegOpenKeyExA","RegCloseKey",
    "RegSetValueExA","CryptEncrypt","CryptDecrypt","GetAdaptersInfo",
    "GetComputerNameA","GetUserNameA","GetSystemInfo","GetVersionExA",
    "OutputDebugStringA","OutputDebugStringW","DebugBreak","GetCurrentProcess",
    "GetCurrentThread","HeapCreate","HeapAlloc","GetProcessHeap","CreateThread",
    "ExitThread","SuspendThread","ResumeThread","WaitForSingleObject",
    "GetExitCodeThread","NtQueryInformationProcess","ZwQueryInformationProcess",
    "RtlAdjustPrivilege","NtSetInformationThread","OpenSCManagerA","CreateServiceA",
    "StartServiceA","DeleteService","fopen","fread","fwrite","printf","fprintf",
    "malloc","calloc","free","memcpy","memset","strlen","strcmp","strcpy","system",
    "popen","execve","fork","ptrace","getenv","uname","dlopen","dlsym","mprotect",
    "VirtualFree","GetLastError","SetLastError","FormatMessageA","GetModuleFileNameA",
    "GetModuleFileNameW","FindFirstFileA","FindNextFileA","CreateDirectoryA","DeleteFileA",
    "CopyFileA","MoveFileA","GetTempPathA","GetWindowsDirectoryA","GetSystemDirectoryA",
    "NtAllocateVirtualMemory","NtProtectVirtualMemory","NtFreeVirtualMemory",
    "NtReadVirtualMemory","NtWriteVirtualMemory","NtOpenProcess","NtClose",
    "NtCreateThreadEx","NtQuerySystemInformation","NtGetContextThread",
    "NtSetContextThread","NtSuspendThread","NtResumeThread","LdrLoadDll",
    "RtlCreateUserThread","CreateRemoteThread","ReadProcessMemory",
    "WriteProcessMemory","VirtualAllocEx","OpenThread","GetThreadContext",
    "SetThreadContext","CreateEventA","SetEvent","ResetEvent","CreateMutexA",
    "LoadLibraryExA","LoadLibraryExW","ExpandEnvironmentStringsA","GetNativeSystemInfo",
    "OpenProcessToken","LookupPrivilegeValueA","AdjustTokenPrivileges",
    "RegQueryValueExA","RegQueryValueExW","RegCreateKeyExA","RegEnumKeyExA",
    "RegDeleteValueA","CryptAcquireContextA","CryptGenRandom","CryptDestroyContext",
    "InternetReadFile","HttpOpenRequestA","HttpAddRequestHeadersA","InternetCloseHandle",
    "URLDownloadToFileW","InternetOpenW","InternetConnectW",
    "CoInitialize","CoCreateInstance","CoUninitialize",
    "WinHttpOpen","WinHttpConnect","WinHttpOpenRequest","WinHttpSendRequest",
    "WinHttpReceiveResponse","WinHttpReadData","WinHttpCloseHandle",
    "BCryptOpenAlgorithmProvider","BCryptGenerateSymmetricKey","BCryptEncrypt","BCryptDecrypt",
    "BCryptCreateHash","BCryptHashData","BCryptFinishHash","NCryptOpenKey",
    "CertOpenStore","CertFindCertificateInStore","CryptImportKey","CryptCreateHash",
    "CryptHashData","CryptDeriveKey","NtCreateFile","NtMapViewOfSection","NtUnmapViewOfSection",
    "NtCreateSection","NtDelayExecution","RtlMoveMemory","RtlZeroMemory","RtlCopyMemory",
    "CreateToolhelp32Snapshot","Process32First","Process32Next","Module32First","Module32Next",
    "K32EnumProcesses","SetWindowsHookExA","GetAsyncKeyState","BitBlt","GetClipboardData",
    "OpenClipboard","SetFileAttributesA","SHGetFolderPathA","GetLogicalDrives",
    "CreateNamedPipeA","ConnectNamedPipe","TransactNamedPipe","bind","listen","accept",
    "getaddrinfo","sendto","recvfrom","mmap","prctl","sysctl","task_for_pid",
    "mach_vm_protect","posix_spawn","chmod","chown","unlink","rename","remove",
    "curl_easy_init","curl_easy_perform","SSL_connect","SSL_write","SSL_read",
    "EVP_EncryptInit_ex","EVP_DecryptInit_ex","AES_set_encrypt_key",
    "CreateMutexW","OpenMutexA","OpenMutexW","CreateProcessInternalW",
    NULL
};
static const char *const API_MODS[] = {
    "KERNEL32.DLL","USER32.DLL","ADVAPI32.DLL","WS2_32.DLL","NTDLL.DLL",
    "GDI32.DLL","SHELL32.DLL","MSVCRT.DLL","IPHLPAPI.DLL","WININET.DLL","OLE32.DLL",
    "WINHTTP.DLL","BCRYPT.DLL","CRYPT32.DLL","PSAPI.DLL", NULL
};

static uint32_t hash_variant(int algo, const uint8_t *buf, size_t n) {
    switch (algo) {
    case HASH_ROR13: return hash_bytes_ror13(buf, n);
    case HASH_CRC32: return hash_bytes_crc32(buf, n);
    case HASH_DJB2: return hash_bytes_djb2(buf, n);
    default: return hash_bytes_fnv1a(buf, n);
    }
}
/* Resolve a hash value against the dictionary (name-only, +NUL, and
   MODULE\0name / MODULE\0name\0 shellcode conventions). */
static void resolve_hash(int algo, uint32_t hv, char *out, size_t cap) {
    int di, mi, variant;
    out[0] = '\0';
    for (di = 0; API_DICT[di]; di++) {
        const char *name = API_DICT[di];
        size_t nl = strlen(name);
        uint8_t buf[512];
        /* variant 0: name only; 1: name + NUL */
        memcpy(buf, name, nl);
        if (hash_variant(algo, buf, nl) == hv) { snprintf(out, cap, "%s", name); return; }
        buf[nl] = 0;
        if (hash_variant(algo, buf, nl + 1) == hv) { snprintf(out, cap, "%s", name); return; }
        /* variant 2: UPPERCASE export name (common in ROR13 shellcode resolvers) */
        if (algo == HASH_ROR13 && nl < sizeof buf) {
            size_t ui;
            for (ui = 0; ui < nl; ui++) buf[ui] = (uint8_t)toupper((unsigned char)name[ui]);
            if (hash_variant(algo, buf, nl) == hv) { snprintf(out, cap, "%s", name); return; }
            memcpy(buf, name, nl);
        }
        for (mi = 0; API_MODS[mi]; mi++) {
            const char *mod = API_MODS[mi];
            size_t ml = strlen(mod);
            for (variant = 0; variant < 2; variant++) {
                size_t p = 0;
                memcpy(buf + p, mod, ml); p += ml;
                if (variant == 1) { /* dotted form */ buf[p++] = '.'; }
                else buf[p++] = 0;
                memcpy(buf + p, name, nl); p += nl;
                if (hash_variant(algo, buf, p) == hv) {
                    snprintf(out, cap, "%s!%s", mod, name);
                    return;
                }
                buf[p] = 0;
                if (hash_variant(algo, buf, p + 1) == hv) {
                    snprintf(out, cap, "%s!%s", mod, name);
                    return;
                }
            }
        }
    }
}
static void record_hash(DeobfResults *r, int algo, uint32_t v, size_t off) {
    char resolved[96];
    if (v == 0) return;
    resolve_hash(algo, v, resolved, sizeof resolved);
    push_hash(r, v, off, algo, resolved);
}

bool deobf_resolve_hash(uint32_t hv, int algo_hint, int *out_algo, char *out_name, size_t cap) {
    int a, lo, hi;
    if (!out_name || cap == 0) return false;
    out_name[0] = '\0';
    if (hv == 0) return false;
    lo = (algo_hint >= 0 && algo_hint <= HASH_FNV1A) ? algo_hint : HASH_ROR13;
    hi = (algo_hint >= 0 && algo_hint <= HASH_FNV1A) ? algo_hint : HASH_FNV1A;
    for (a = lo; a <= hi; a++) {
        resolve_hash(a, hv, out_name, cap);
        if (out_name[0]) {
            if (out_algo) *out_algo = a;
            return true;
        }
    }
    return false;
}

/* ---------------- operand text helpers ---------------- */
static void op_first(const Insn *ins, char *buf, size_t cap) {
    const char *comma = strstr(ins->operands, ", ");
    size_t n = comma ? (size_t)(comma - ins->operands) : strlen(ins->operands);
    if (n >= cap) n = cap - 1;
    memcpy(buf, ins->operands, n);
    buf[n] = '\0';
}
static void op_second(const Insn *ins, char *buf, size_t cap) {
    const char *comma = strstr(ins->operands, ", ");
    const char *s = comma ? comma + 2 : "";
    size_t n = strcspn(s, ";");
    if (n >= cap) n = cap - 1;
    memcpy(buf, s, n);
    while (n > 0 && buf[n - 1] == ' ') buf[--n] = '\0';
    buf[n] = '\0';
}
static bool parse_imm(const char *s, long long *out) {
    char *end = NULL;
    long long v;
    while (*s == '#') s++;
    if (!*s) return false;
    v = strtoll(s, &end, 0);
    if (end == s) return false;
    *out = v;
    return true;
}
static bool second_imm(const Insn *ins, long long *out) {
    char buf[64];
    op_second(ins, buf, sizeof buf);
    return parse_imm(buf, out);
}
static bool ops_equal2(const Insn *ins) {
    char a[64], b[64];
    op_first(ins, a, sizeof a);
    op_second(ins, b, sizeof b);
    return a[0] && !strcmp(a, b);
}
static bool is_print_u8(uint8_t c) { return c >= 32 && c < 127; }

/* ---------------- streaming sweep ---------------- */
typedef struct { size_t off; uint64_t va; Insn ins; } Rec;
#define RING_N 24
typedef struct {
    DeobfResults *r;
    const BinaryFile *b;
    Rec ring[RING_N];
    int nr;                 /* total insns pushed */
    int nop_run;
    size_t nop_start;
    uint64_t nop_va;
} SweepCtx;

static void flush_nops(SweepCtx *ctx) {
    if (ctx->nop_run >= 3) {
        char note[64];
        snprintf(note, sizeof note, "nop sled x%d (padding/junk)", ctx->nop_run);
        add_ann(ctx->r, ctx->nop_start, ctx->nop_va, ANN_JUNK, note);
    }
    ctx->nop_run = 0;
}
static const Rec *ring_back(SweepCtx *ctx, int back) {
    /* back=1 -> most recent previous insn (excluding current, not yet pushed) */
    int idx = ctx->nr - back;
    if (idx < 0) return NULL;
    return &ctx->ring[idx % RING_N];
}
static void ring_push(SweepCtx *ctx, size_t off, uint64_t va, const Insn *ins) {
    Rec *rec = &ctx->ring[ctx->nr % RING_N];
    rec->off = off; rec->va = va; rec->ins = *ins;
    ctx->nr++;
}
static void scan_mov_imm_back(SweepCtx *ctx, int max_back, uint32_t exclude1, uint32_t exclude2, int algo) {
    int k, recorded = 0;
    for (k = 1; k <= max_back && recorded < 3; k++) {
        const Rec *p = ring_back(ctx, k);
        long long v;
        if (!p) break;
        if (strcmp(p->ins.mnemonic, "mov")) continue;
        if (!second_imm(&p->ins, &v)) continue;
        if ((uint32_t)v == exclude1 || (uint32_t)v == exclude2) continue;
        record_hash(ctx->r, algo, (uint32_t)v, p->off);
        recorded++;
    }
}

/* parent register names for low-byte regs (al->rax,eax; cl->rcx,ecx; ...) */
static bool reg8_parent(const char *r8, const char *cand) {
    static const char *const lo[8] = { "al","cl","dl","bl","spl","bpl","sil","dil" };
    static const char *const p64[8] = { "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi" };
    static const char *const p32[8] = { "eax","ecx","edx","ebx","esp","ebp","esi","edi" };
    int i;
    for (i = 0; i < 8; i++)
        if (!strcmp(r8, lo[i]) && (!strcmp(cand, p64[i]) || !strcmp(cand, p32[i]) || !strcmp(cand, lo[i])))
            return true;
    /* r8b..r15b parents */
    if (r8[0] == 'r' && r8[1] != '\0' && isdigit((unsigned char)r8[1])) {
        char want[8];
        size_t wl;
        if (!strcmp(cand, r8)) return true; /* moved directly into the byte reg */
        snprintf(want, sizeof want, "%s", r8);
        wl = strlen(want);
        if (wl > 0 && want[wl - 1] == 'b') want[--wl] = '\0';
        if (!strcmp(cand, want)) return true;
        if (wl + 1 < sizeof want) {
            want[wl] = 'd'; want[wl + 1] = '\0';
            if (!strcmp(cand, want)) return true;
        }
    }
    return false;
}
static bool is_len_reg(const char *r) {
    static const char *const L[] = { "ecx","edx","rcx","rdx","r8d","r9d","r8","r9","cx","dx", NULL };
    int i;
    for (i = 0; L[i]; i++) if (!strcmp(r, L[i])) return true;
    return false;
}

/* Try to recover an XOR decoder stub anchored at ring record `xrec`
   (the xor [base],key insn). ctx->nr includes records after xrec
   (the backward branch that triggered us is already at ring back 1). */
static void try_xor_stub(SweepCtx *ctx, const Rec *xrec) {
    const BinaryFile *b = ctx->b;
    DeobfResults *r = ctx->r;
    char first[96], second[64], base[32];
    uint8_t key = 0;
    bool have_key = false;
    uint64_t buf_va = 0;
    size_t buf_off = 0;
    int len = -1, i, out_len = 0, text_len;
    DecodedString ds;
    const char *br;
    size_t bi;

    if (strcmp(xrec->ins.mnemonic, "xor")) return;
    op_first(&xrec->ins, first, sizeof first);
    op_second(&xrec->ins, second, sizeof second);
    if (first[0] != '[') return;
    /* base register = first token inside brackets */
    br = first + 1;
    bi = 0;
    while (br[bi] && (isalnum((unsigned char)br[bi])) && bi < sizeof base - 1) {
        base[bi] = br[bi];
        bi++;
    }
    base[bi] = '\0';
    if (bi == 0) return;

    /* key: immediate operand, or mov reg8,imm scanning backwards */
    {
        long long v;
        if (parse_imm(second, &v)) { key = (uint8_t)v; have_key = true; }
    }
    if (!have_key) {
        for (i = 1; i <= RING_N - 1; i++) {
            const Rec *p;
            char pf[64];
            long long v;
            /* walk records strictly older than xrec: xrec sits at some
               absolute index; ring_back(1) is the newest pushed (the
               triggering branch) - scan from just before xrec */
            p = ring_back(ctx, i);
            if (!p) break;
            if (p->va >= xrec->va) continue;
            op_first(&p->ins, pf, sizeof pf);
            if (!strcmp(p->ins.mnemonic, "xor") && ops_equal2(&p->ins)) { have_key = false; break; }
            if (!strcmp(p->ins.mnemonic, "mov") && reg8_parent(second, pf) && second_imm(&p->ins, &v)) {
                key = (uint8_t)(v & 0xFF);
                have_key = true;
                break;
            }
        }
    }
    if (!have_key || key == 0) return;

    /* buffer: lea base,[rip..] ; VA   or   mov base, imm  (before xor) */
    {
        int k;
        for (k = 1; k <= RING_N - 1; k++) {
            const Rec *p = ring_back(ctx, k);
            char pf[64], ps[96];
            if (!p) break;
            if (p->va >= xrec->va) continue;
            op_first(&p->ins, pf, sizeof pf);
            if (strcmp(pf, base)) continue;
            if (!strcmp(p->ins.mnemonic, "lea")) {
                const char *semi = strstr(p->ins.operands, "; 0x");
                if (semi) { buf_va = strtoull(semi + 2, NULL, 0); break; }
            }
            if (!strcmp(p->ins.mnemonic, "mov")) {
                long long v;
                op_second(&p->ins, ps, sizeof ps);
                if (parse_imm(ps, &v) && v > 0) { buf_va = (uint64_t)v; break; }
            }
        }
    }
    if (!buf_va) return;
    if (!binary_va_to_off(b, buf_va, &buf_off)) return;
    /* dedup by buffer VA */
    for (i = 0; i < r->nstrs; i++)
        if (r->strs[i].kind == DEOBF_STR_STUB && r->strs[i].va == buf_va) return;

    /* length: mov lenreg, imm before the xor; else decode-run */
    {
        int k;
        for (k = 1; k <= RING_N - 1; k++) {
            const Rec *p = ring_back(ctx, k);
            char pf[64];
            long long v;
            if (!p) break;
            if (p->va >= xrec->va) continue;
            op_first(&p->ins, pf, sizeof pf);
            if (!strcmp(p->ins.mnemonic, "mov") && is_len_reg(pf) && second_imm(&p->ins, &v) &&
                v >= 4 && v <= 65536) {
                len = (int)v;
                break;
            }
        }
    }
    if (len < 0) {
        size_t q = buf_off;
        while (q < b->len && (int)(q - buf_off) < 4096) {
            uint8_t plain = (uint8_t)(b->data[q] ^ key);
            if (is_print_u8(plain)) q++;
            else if (plain == 0) { q++; break; }
            else break;
        }
        len = (int)(q - buf_off);
    }
    if (len < 4 || buf_off + (size_t)len > b->len) return;
    /* validate: all printable except optional trailing NUL */
    text_len = len;
    if ((uint8_t)(b->data[buf_off + (size_t)len - 1] ^ key) == 0) text_len = len - 1;
    for (i = 0; i < text_len; i++)
        if (!is_print_u8((uint8_t)(b->data[buf_off + (size_t)i] ^ key))) return;
    if (text_len < 4) return;

    memset(&ds, 0, sizeof ds);
    ds.off = buf_off;
    ds.va = buf_va;
    ds.len = len;
    ds.key = key;
    ds.kind = DEOBF_STR_STUB;
    out_len = text_len < (int)sizeof ds.text - 1 ? text_len : (int)sizeof ds.text - 1;
    for (i = 0; i < out_len; i++)
        ds.text[i] = (char)(b->data[buf_off + (size_t)i] ^ key);
    ds.text[out_len] = '\0';
    push_str(r, &ds);
}

/* ---------------- sweep callback: junk/opaque/subst/antidebug/hash/stub ---------------- */
static void sweep_cb(const BinaryFile *b, size_t off, uint64_t va, const Insn *ins, void *vctx) {
    SweepCtx *ctx = (SweepCtx *)vctx;
    char f1[96], f2[96];
    (void)b;
    op_first(ins, f1, sizeof f1);
    op_second(ins, f2, sizeof f2);

    /* nop runs */
    if (!strcmp(ins->mnemonic, "nop")) {
        if (ctx->nop_run == 0) { ctx->nop_start = off; ctx->nop_va = va; }
        ctx->nop_run++;
    } else {
        flush_nops(ctx);
    }
    /* junk: mov reg,reg / xchg reg,reg / lea reg,[reg] */
    if (!strcmp(ins->mnemonic, "mov") && ops_equal2(ins))
        add_ann(ctx->r, off, va, ANN_JUNK, "mov reg, reg (no-op)");
    if (!strcmp(ins->mnemonic, "xchg") && ops_equal2(ins))
        add_ann(ctx->r, off, va, ANN_JUNK, "xchg reg, reg (no-op)");
    if (!strcmp(ins->mnemonic, "lea")) {
        char inner[80];
        const char *lb = strchr(f2, '[');
        const char *rb = strchr(f2, ']');
        if (lb && rb && (size_t)(rb - lb - 1) < sizeof inner) {
            memcpy(inner, lb + 1, (size_t)(rb - lb - 1));
            inner[rb - lb - 1] = '\0';
            if (!strcmp(inner, f1))
                add_ann(ctx->r, off, va, ANN_JUNK, "lea reg, [reg] (no-op)");
        }
    }
    /* junk: alu reg, 0 */
    if ((!strcmp(ins->mnemonic, "add") || !strcmp(ins->mnemonic, "sub") ||
         !strcmp(ins->mnemonic, "xor") || !strcmp(ins->mnemonic, "and") ||
         !strcmp(ins->mnemonic, "or")) && (!strcmp(f2, "0x0") || !strcmp(f2, "0"))) {
        char note[96];
        snprintf(note, sizeof note, "%s %s, 0 (no-op)", ins->mnemonic, f1);
        add_ann(ctx->r, off, va, ANN_JUNK, note);
    }
    /* junk: push r / pop r consecutive */
    if (!strcmp(ins->mnemonic, "pop")) {
        const Rec *p = ring_back(ctx, 1);
        if (p && !strcmp(p->ins.mnemonic, "push")) {
            char pf[32];
            op_first(&p->ins, pf, sizeof pf);
            if (!strcmp(pf, f1))
                add_ann(ctx->r, off, va, ANN_JUNK, "push/pop pair (no-op)");
        }
    }
    /* substitution hints */
    if (!strcmp(ins->mnemonic, "xor") && ops_equal2(ins)) {
        char note[96];
        snprintf(note, sizeof note, "xor %s, %s  =  mov %s, 0", f1, f2, f1);
        add_ann(ctx->r, off, va, ANN_SUBST, note);
    }
    if (!strcmp(ins->mnemonic, "mov") && (!strcmp(f2, "0x0") || !strcmp(f2, "0"))) {
        char note[96];
        snprintf(note, sizeof note, "mov %s, 0  (canonical: xor %s, %s)", f1, f1, f1);
        add_ann(ctx->r, off, va, ANN_SUBST, note);
    }
    /* anti-debug indicators */
    if (!strcmp(ins->mnemonic, "rdtsc"))
        add_ann(ctx->r, off, va, ANN_ANTIDEBUG, "rdtsc (timing check?)");
    if (!strcmp(ins->mnemonic, "rdtscp"))
        add_ann(ctx->r, off, va, ANN_ANTIDEBUG, "rdtscp (timing check?)");
    if (!strcmp(ins->mnemonic, "cpuid"))
        add_ann(ctx->r, off, va, ANN_ANTIDEBUG, "cpuid (VM check?)");
    if (!strcmp(ins->mnemonic, "sidt") || !strcmp(ins->mnemonic, "sgdt") || !strcmp(ins->mnemonic, "sldt"))
        add_ann(ctx->r, off, va, ANN_ANTIDEBUG, "descriptor table read (VM/hypervisor check?)");
    if (!strcmp(ins->mnemonic, "mrs") &&
        (strstr(ins->operands, "pmccntr") || strstr(ins->operands, "cntvct")))
        add_ann(ctx->r, off, va, ANN_ANTIDEBUG, "ARM64 cycle/timer counter read (anti-debug?)");
    if (!strcmp(ins->mnemonic, "int") && !strcmp(f1, "0x2d"))
        add_ann(ctx->r, off, va, ANN_ANTIDEBUG, "int 0x2d (debugger trap)");

    /* opaque predicate: cmp r, r followed by conditional branch (always equal) */
    if (ins->is_branch && !ins->is_call && strcmp(ins->mnemonic, "jmp") != 0 && strcmp(ins->mnemonic, "b") != 0) {
        const Rec *r1 = ring_back(ctx, 1);
        if (r1 && !strcmp(r1->ins.mnemonic, "cmp") && ops_equal2(&r1->ins)) {
            add_ann(ctx->r, off, va, ANN_OPAQUE,
                    "opaque predicate (cmp reg, reg yields constant flags)");
        }
    }

    /* opaque parity predicate: imul r,r,evenK ; and r,1 ; test/cmp r,0 ; jcc */
    if (ins->is_branch && !ins->is_call) {
        const Rec *r1 = ring_back(ctx, 1); /* test/cmp */
        const Rec *r2 = ring_back(ctx, 2); /* and */
        const Rec *r3 = ring_back(ctx, 3); /* imul */
        if (r1 && r2 && r3 &&
            (!strcmp(r1->ins.mnemonic, "test") || !strcmp(r1->ins.mnemonic, "cmp")) &&
            !strcmp(r2->ins.mnemonic, "and") && !strcmp(r3->ins.mnemonic, "imul")) {
            char a1[48], a2[48], a3[48], t1[48], t2[48];
            long long v1, v2;
            op_first(&r1->ins, a1, sizeof a1); op_second(&r1->ins, t1, sizeof t1);
            op_first(&r2->ins, a2, sizeof a2); op_second(&r2->ins, t2, sizeof t2);
            op_first(&r3->ins, a3, sizeof a3);
            if (parse_imm(t1, &v1) && v1 == 0 && parse_imm(t2, &v2) && v2 == 1 &&
                !strcmp(a1, a2) && !strcmp(a1, a3)) {
                /* third imul operand imm must be even: parse after last comma */
                const char *last = strrchr(r3->ins.operands, ',');
                long long iv;
                if (last && parse_imm(last + 1, &iv) && (iv & 1LL) == 0)
                    add_ann(ctx->r, off, va, ANN_OPAQUE,
                            "opaque predicate (parity: imul even, and 1 = always 0)");
            }
        }
    }

    /* API hash triggers */
    if (!strcmp(ins->mnemonic, "ror")) {
        long long rv;
        if (second_imm(ins, &rv) && rv == 13)
            scan_mov_imm_back(ctx, 6, 0, 0, HASH_ROR13);
    }
    if (!strcmp(ins->mnemonic, "imul")) {
        /* 3-operand form only: the multiplier is the last operand */
        const char *last = strrchr(ins->operands, ',');
        long long iv;
        if (last && parse_imm(last + 1, &iv)) {
            if (iv == 0x21)
                scan_mov_imm_back(ctx, 10, 5381, 0x21, HASH_DJB2);
            if (iv == 0x01000193LL)
                scan_mov_imm_back(ctx, 10, 0x01000193u, 0, HASH_FNV1A);
        }
    }
    if (off + 3 < ctx->b->len && ctx->b->data[off] == 0xF2 && ctx->b->data[off + 1] == 0x0F &&
        ctx->b->data[off + 2] == 0x38 && ctx->b->data[off + 3] == 0xF1)
        scan_mov_imm_back(ctx, 6, 0, 0, HASH_CRC32);

    /* XOR stub: backward branch closing a loop containing xor [mem],k */
    if (ins->is_branch && !ins->is_call && ins->has_target && ins->target <= va) {
        int k;
        for (k = 1; k <= RING_N - 1; k++) {
            const Rec *p = ring_back(ctx, k);
            if (!p) break;
            if (p->va >= ins->target && p->va < va &&
                !strcmp(p->ins.mnemonic, "xor")) {
                char pf[96];
                op_first(&p->ins, pf, sizeof pf);
                if (pf[0] == '[') { try_xor_stub(ctx, p); break; }
            }
        }
    }
    ring_push(ctx, off, va, ins);
    (void)f1; (void)f2;
}

static void sweep_exec_deobf(const BinaryFile *b, SweepCtx *ctx, int max_insns) {
    int si, done = 0;
    if (!b || !b->data) return;
    for (si = 0; si < b->nsec; si++) {
        const BinSection *s = &b->secs[si];
        size_t end, off;
        uint64_t va;
        if (!(s->flags & BIN_SEC_EXEC)) continue;
        if (!s->file_size || s->file_off > (uint64_t)b->len) continue;
        off = (size_t)s->file_off;
        end = s->file_size > (uint64_t)(b->len - off) ? b->len : off + (size_t)s->file_size;
        va = s->vaddr;
        ctx->nr = 0;
        ctx->nop_run = 0;
        while (off < end && done < max_insns) {
            Insn ins;
            int step = disasm_at(b, off, va, &ins);
            if (step < 1) step = 1;
            sweep_cb(b, off, va, &ins, ctx);
            off += (size_t)step;
            va += (uint64_t)step;
            done++;
        }
        flush_nops(ctx);
        if (done >= max_insns) break;
    }
}

/* ---------------- stack strings ---------------- */
typedef struct { int disp; uint8_t v; } DispByte;
static void emit_stack_cluster(DeobfResults *r, DispByte *items, int n, size_t first_off) {
    int i, j, run_start;
    if (n <= 0) return;
    /* insertion sort by disp */
    for (i = 1; i < n; i++) {
        DispByte t = items[i];
        j = i - 1;
        while (j >= 0 && items[j].disp > t.disp) { items[j + 1] = items[j]; j--; }
        items[j + 1] = t;
    }
    /* dedup disp (keep first) */
    {
        int w = 0;
        for (i = 0; i < n; i++) {
            if (w > 0 && items[i].disp == items[w - 1].disp) continue;
            items[w++] = items[i];
        }
        n = w;
    }
    i = 0;
    while (i < n) {
        if (!is_print_u8(items[i].v)) { i++; continue; }
        run_start = i;
        while (i < n && items[i].disp == items[run_start].disp + (i - run_start) &&
               is_print_u8(items[i].v)) i++;
        if (i - run_start >= 4) {
            DecodedString ds;
            int rl = i - run_start;
            memset(&ds, 0, sizeof ds);
            ds.off = first_off;
            ds.va = 0;
            ds.len = rl;
            ds.key = 0;
            ds.kind = DEOBF_STR_STACK;
            {
                int cpl = rl < (int)sizeof ds.text - 1 ? rl : (int)sizeof ds.text - 1;
                int k;
                for (k = 0; k < cpl; k++) ds.text[k] = (char)items[run_start + k].v;
                ds.text[cpl] = '\0';
            }
            push_str(r, &ds);
        }
    }
}

static bool imm32_looks_ascii(const uint8_t *p, int *out_len) {
    int k, alnum = 0, len = 4;
    for (k = 0; k < 4; k++) {
        if (p[k] == 0) { len = k; break; }
        if (!is_print_u8(p[k])) return false;
        if (isalnum(p[k])) alnum++;
    }
    if (len == 0 || (len < 4 && alnum == 0)) return false;
    /* Require remaining bytes after NUL to be 0 */
    for (k = len; k < 4; k++) if (p[k] != 0) return false;
    if (out_len) *out_len = len;
    return true;
}

static bool imm64_looks_ascii(const uint8_t *p, int *out_len) {
    int k, alnum = 0, len = 8;
    for (k = 0; k < 8; k++) {
        if (p[k] == 0) { len = k; break; }
        if (!is_print_u8(p[k])) return false;
        if (isalnum(p[k])) alnum++;
    }
    if (len < 2 || alnum == 0) return false;
    for (k = len; k < 8; k++) if (p[k] != 0) return false;
    if (out_len) *out_len = len;
    return true;
}

static void scan_stack_x86(const BinaryFile *b, DeobfResults *r) {
    DispByte items[1024];
    int n = 0, base_kind = -1; /* 0 rsp, 1 rbp */
    size_t i = 0, cluster_start = 0, prev_end = 0;
    while (i + 4 <= b->len) {
        int matched = 0, this_base = -1, plen = 0, k;
        int disp = 0, nbytes = 1;
        uint8_t vals[8];
        const uint8_t *d = b->data;
        if (d[i] == 0xC6 && d[i + 1] == 0x44 && d[i + 2] == 0x24 && i + 5 <= b->len) {
            this_base = 0; disp = d[i + 3]; vals[0] = d[i + 4]; nbytes = 1; plen = 5; matched = 1;
        } else if (d[i] == 0xC6 && d[i + 1] == 0x04 && d[i + 2] == 0x24) {
            this_base = 0; disp = 0; vals[0] = d[i + 3]; nbytes = 1; plen = 4; matched = 1;
        } else if (d[i] == 0xC6 && d[i + 1] == 0x45) {
            this_base = 1; disp = (int8_t)d[i + 2]; vals[0] = d[i + 3]; nbytes = 1; plen = 4; matched = 1;
        } else if (d[i] == 0xC7 && d[i + 1] == 0x45 && i + 7 <= b->len) {
            int al = 0;
            if (imm32_looks_ascii(d + i + 3, &al)) {
                this_base = 1; disp = (int8_t)d[i + 2];
                for (k = 0; k < al; k++) vals[k] = d[i + 3 + k];
                nbytes = al; plen = 7; matched = 1;
            }
        } else if (d[i] == 0xC7 && d[i + 1] == 0x44 && d[i + 2] == 0x24 && i + 8 <= b->len) {
            int al = 0;
            if (imm32_looks_ascii(d + i + 4, &al)) {
                this_base = 0; disp = d[i + 3];
                for (k = 0; k < al; k++) vals[k] = d[i + 4 + k];
                nbytes = al; plen = 8; matched = 1;
            }
        } else if (d[i] == 0xC7 && d[i + 1] == 0x04 && d[i + 2] == 0x24 && i + 7 <= b->len) {
            int al = 0;
            if (imm32_looks_ascii(d + i + 3, &al)) {
                this_base = 0; disp = 0;
                for (k = 0; k < al; k++) vals[k] = d[i + 3 + k];
                nbytes = al; plen = 7; matched = 1;
            }
        } else if (d[i] == 0x48 && d[i + 1] >= 0xB8 && d[i + 1] <= 0xBF && i + 14 <= b->len) {
            /* movabs r64, imm64 ; mov [rbp+disp8], r64  OR  mov [rsp+disp8], r64 */
            int reg = d[i + 1] - 0xB8;
            int al = 0;
            if (imm64_looks_ascii(d + i + 2, &al)) {
                if (d[i + 10] == 0x48 && d[i + 11] == 0x89 &&
                    d[i + 12] == (uint8_t)(0x45 + (reg << 3))) {
                    this_base = 1; disp = (int8_t)d[i + 13];
                    for (k = 0; k < al; k++) vals[k] = d[i + 2 + k];
                    nbytes = al; plen = 14; matched = 1;
                } else if (i + 15 <= b->len && d[i + 10] == 0x48 && d[i + 11] == 0x89 &&
                           d[i + 12] == (uint8_t)(0x44 + (reg << 3)) && d[i + 13] == 0x24) {
                    this_base = 0; disp = d[i + 14];
                    for (k = 0; k < al; k++) vals[k] = d[i + 2 + k];
                    nbytes = al; plen = 15; matched = 1;
                } else if (d[i + 10] == 0x48 && d[i + 11] == 0x89 &&
                           d[i + 12] == (uint8_t)(0x04 + (reg << 3)) && d[i + 13] == 0x24) {
                    this_base = 0; disp = 0;
                    for (k = 0; k < al; k++) vals[k] = d[i + 2 + k];
                    nbytes = al; plen = 14; matched = 1;
                }
            }
        }
        if (matched && (n == 0 || (this_base == base_kind && i == prev_end))) {
            if (n == 0) { base_kind = this_base; cluster_start = i; }
            for (k = 0; k < nbytes && n < 1024; k++) {
                items[n].disp = disp + k;
                items[n].v = vals[k];
                n++;
            }
            prev_end = i + (size_t)plen;
            i = prev_end;
            continue;
        }
        if (n > 0) { emit_stack_cluster(r, items, n, cluster_start); n = 0; base_kind = -1; }
        /* If current instruction matched but broke continuity, start fresh cluster at i. */
        if (matched) {
            base_kind = this_base;
            cluster_start = i;
            for (k = 0; k < nbytes && n < 1024; k++) {
                items[n].disp = disp + k;
                items[n].v = vals[k];
                n++;
            }
            prev_end = i + (size_t)plen;
            i = prev_end;
            continue;
        }
        i++;
    }
    if (n > 0) emit_stack_cluster(r, items, n, cluster_start);
}

static uint32_t word_at(const BinaryFile *b, size_t off) {
    return (uint32_t)b->data[off] | ((uint32_t)b->data[off + 1] << 8) |
           ((uint32_t)b->data[off + 2] << 16) | ((uint32_t)b->data[off + 3] << 24);
}
static void scan_stack_arm64(const BinaryFile *b, DeobfResults *r) {
    DispByte items[1024];
    int n = 0, base_reg = -1;
    size_t i = 0, cluster_start = 0, prev_end = 0;
    while (i + 4 <= b->len) {
        uint32_t w = word_at(b, i);
        int matched = 0, this_base = -1, disp = 0;
        uint8_t val = 0;
        /* movz wR, #imm8 (hw=0) then strb wR, [xB, #imm12] within 2 words */
        int is_movz8 = (((w >> 23) & 0x3Fu) == 0x25u) && (((w >> 29) & 3u) == 2u) &&
                       (((w >> 21) & 3u) == 0u) && (((w >> 5) & 0xFFFFu) < 256u);
        if (is_movz8) {
            int rd = w & 31, step;
            for (step = 1; step <= 2; step++) {
                size_t so = i + (size_t)step * 4;
                uint32_t s;
                if (so + 4 > b->len) break;
                s = word_at(b, so);
                if ((((s >> 24) & 0x3Fu) == 0x39u) && (((s >> 30) & 3u) == 0u) &&
                    (((s >> 22) & 3u) == 0u) && ((int)(s & 31u) == rd)) {
                    this_base = (int)((s >> 5) & 31u);
                    disp = (int)((s >> 10) & 0xFFFu);
                    val = (uint8_t)((w >> 5) & 0xFFu);
                    matched = 1;
                    break;
                }
            }
        }
        if (matched && (n == 0 || (this_base == base_reg && i == prev_end))) {
            if (n == 0) { base_reg = this_base; cluster_start = i; }
            if (n < 1024) { items[n].disp = disp; items[n].v = val; n++; }
            prev_end = i + 4;
            i = prev_end;
            continue;
        }
        if (n > 0) { emit_stack_cluster(r, items, n, cluster_start); n = 0; base_reg = -1; }
        i += 4;
    }
    if (n > 0) emit_stack_cluster(r, items, n, cluster_start);
}

/* ---------------- single-byte XOR runs ---------------- */
/* Encoded string blobs live in data, never in code: scanning executable
   sections produces gibberish decodes of instruction bytes between NULs,
   so callers restrict this to non-exec ranges (whole file for RAW). */
static void scan_xor_runs_range(const BinaryFile *b, DeobfResults *r,
                                size_t lo, size_t hi) {
    size_t i = lo;
    while (i < hi) {
        size_t start, j, run_len, wend;
        bool ok[256];
        int k, alive;
        if (b->data[i] == 0) { i++; continue; }
        start = i;
        while (i < hi && b->data[i] != 0 && i - start < 1048576) i++;
        run_len = i - start;
        if (run_len < 8) continue;
        /* Encoded text must LOOK encoded before decoding: plain strings
           are ~100% printable and decode to gibberish under wrong keys,
           so require a real share of non-printable raw bytes. */
        {
            size_t t, np = 0;
            for (t = start; t < i; t++) if (!is_print_u8(b->data[t])) np++;
            if (np * 5 < run_len) continue; /* <20% non-printable: plain text */
        }
        /* Key selection runs on a bounded prefix window (a 1 MB run
           would otherwise cost 255M filter steps); the winner is then
           verified over the full run. Runs <= 512 B behave exactly as
           before (window == run). */
        wend = start + (run_len < 512 ? run_len : 512);
        for (k = 1; k < 256; k++) ok[k] = true;
        ok[0] = false;
        alive = 255;
        /* filter over all but the last byte (last may decode to NUL) */
        for (j = start; j + 1 < wend; j++) {
            uint8_t byte = b->data[j];
            for (k = 1; k < 256; k++) {
                if (ok[k] && !is_print_u8((uint8_t)(byte ^ (uint8_t)k))) {
                    ok[k] = false;
                    if (--alive == 0) break;
                }
            }
            if (alive == 0) break;
        }
        /* score every surviving single-byte XOR key; if none survive or score
           too low, fall through to 2-byte XOR and single-byte ADD/SUB checks */
        {
            int best_key = -1, best_score = -1, best_upper = -1;
            size_t best_text_len = 0;
            size_t win_len = wend - start;
            if (alive > 0) for (k = 1; k < 256; k++) {
                uint8_t last_plain;
                size_t text_len, t;
                int score = 0, good = 0, upper = 0, alpha = 0, vowels = 0;
                if (!ok[k]) continue;
                last_plain = (uint8_t)(b->data[wend - 1] ^ (uint8_t)k);
                if (!is_print_u8(last_plain) && last_plain != 0) continue;
                text_len = win_len - (last_plain == 0 ? 1 : 0);
                if (text_len < 8) continue;
                for (t = 0; t < text_len; t++) {
                    uint8_t pc = (uint8_t)(b->data[start + t] ^ (uint8_t)k);
                    if (isalnum(pc) || pc == ' ') good++;
                    if (isalpha(pc)) {
                        /* English letter-frequency weights (etaoin order) */
                        static const uint8_t FREQ[26] = {
                            9,1,3,4,12,2,2,6,7,1,1,4,2,7,8,2,1,6,6,10,3,1,2,1,2,0
                        };
                        score += FREQ[tolower(pc) - 'a'];
                        if (isupper(pc)) upper++;
                        alpha++;
                        if (pc == 'a' || pc == 'e' || pc == 'i' || pc == 'o' || pc == 'u' ||
                            pc == 'A' || pc == 'E' || pc == 'I' || pc == 'O' || pc == 'U') vowels++;
                    } else if (isdigit(pc)) score += 2;
                    else if (pc == ' ') score += 6;
                }
                if ((size_t)good * 10 < text_len * 7) continue;
                /* Random-key decodes of non-text data pass letter-frequency
                   scoring easily; real text keeps a sane vowel share
                   (English ~40%, identifiers ~25-35%). Gate it. */
                if (alpha == 0) continue;
                {
                    int vp = vowels * 100 / alpha;
                    if (vp < 18 || vp > 55) continue;
                }
                /* keys differing by 0x20 flip every letter's case and tie
                   on frequency; prefer the more-uppercase decode */
                if (score > best_score || (score == best_score && upper > best_upper)) {
                    best_score = score; best_key = k; best_text_len = text_len; best_upper = upper;
                }
            }
            if (best_key > 0) {
                DecodedString ds;
                uint8_t bk = (uint8_t)best_key;
                uint8_t flast;
                /* winner must decode the whole run, not just the window */
                for (j = start; j + 1 < i; j++)
                    if (!is_print_u8((uint8_t)(b->data[j] ^ bk))) break;
                if (j + 1 < i) continue;
                flast = (uint8_t)(b->data[i - 1] ^ bk);
                if (!is_print_u8(flast) && flast != 0) continue;
                memset(&ds, 0, sizeof ds);
                ds.off = start;
                ds.len = (int)run_len;
                ds.key = bk;
                ds.kind = DEOBF_STR_XORRUN;
                {
                    uint64_t va = 0;
                    ds.va = binary_off_to_va(b, start, &va) ? va : 0;
                }
                best_text_len = run_len - (flast == 0 ? 1 : 0);
                {
                    size_t cpl = best_text_len < sizeof ds.text - 1 ? best_text_len : sizeof ds.text - 1;
                    size_t t;
                    for (t = 0; t < cpl; t++) ds.text[t] = (char)(b->data[start + t] ^ bk);
                    ds.text[cpl] = '\0';
                }
                push_str(r, &ds);
            } else if (run_len >= 12 && run_len <= 512) {
                /* Fallback 1: 2-byte repeating XOR key (strictly gated on English text) */
                bool ok2[2][256];
                int lane, bk2[2] = { -1, -1 };
                size_t t;
                for (lane = 0; lane < 2; lane++) {
                    static const uint8_t FREQ2[26] = {
                        9,1,3,4,12,2,2,6,7,1,1,4,2,7,8,2,1,6,6,10,3,1,2,1,2,0
                    };
                    int bs2 = -1;
                    size_t last_lane = (run_len - 1) & 1u;
                    for (k = 1; k < 256; k++) ok2[lane][k] = true;
                    ok2[lane][0] = false;
                    for (t = (size_t)lane; t + 1 < run_len; t += 2) {
                        uint8_t by = b->data[start + t];
                        for (k = 1; k < 256; k++)
                            if (ok2[lane][k] && !is_print_u8((uint8_t)(by ^ (uint8_t)k))) ok2[lane][k] = false;
                    }
                    if ((size_t)lane == last_lane) {
                        uint8_t last_by = b->data[start + run_len - 1];
                        for (k = 1; k < 256; k++) {
                            uint8_t lp = (uint8_t)(last_by ^ (uint8_t)k);
                            if (ok2[lane][k] && !is_print_u8(lp) && lp != 0) ok2[lane][k] = false;
                        }
                    }
                    for (k = 1; k < 256; k++) {
                        int sc2 = 0, good2 = 0, cnt2 = 0;
                        if (!ok2[lane][k]) continue;
                        for (t = (size_t)lane; t + 1 < run_len; t += 2) {
                            uint8_t pc = (uint8_t)(b->data[start + t] ^ (uint8_t)k);
                            cnt2++;
                            if (isalnum(pc) || pc == ' ' || pc == ':' || pc == '/' || pc == '.') good2++;
                            if (isalpha(pc)) sc2 += FREQ2[tolower(pc) - 'a'];
                            else if (pc == ' ') sc2 += 6;
                            else if (isdigit(pc)) sc2 += 2;
                            else if (pc == ':' || pc == '/' || pc == '.') sc2 += 1;
                        }
                        if ((size_t)lane == last_lane &&
                            (uint8_t)(b->data[start + run_len - 1] ^ (uint8_t)k) == 0)
                            sc2 += 4; /* clean NUL terminator bonus */
                        if (cnt2 > 0 && good2 * 10 >= cnt2 * 9 && sc2 > bs2) {
                            bs2 = sc2; bk2[lane] = k;
                        }
                    }
                }
                if (bk2[0] > 0 && bk2[1] > 0 && bk2[0] != bk2[1]) {
                    size_t last_idx = run_len - 1;
                    uint8_t lk = (uint8_t)bk2[last_idx & 1u];
                    uint8_t fl = (uint8_t)(b->data[start + last_idx] ^ lk);
                    if (is_print_u8(fl) || fl == 0) {
                        size_t tl = run_len - (fl == 0 ? 1 : 0);
                        int alpha = 0, vowels = 0, good = 0;
                        for (t = 0; t < tl; t++) {
                            uint8_t pc = (uint8_t)(b->data[start + t] ^ (uint8_t)bk2[t & 1u]);
                            if (isalnum(pc) || pc == ' ' || pc == ':' || pc == '/' || pc == '.') good++;
                            if (isalpha(pc)) {
                                alpha++;
                                if (strchr("aeiouAEIOU", (int)pc)) vowels++;
                            }
                        }
                        if (alpha >= 6 && good * 10 >= (int)tl * 9 && vowels * 100 / alpha >= 24 && vowels * 100 / alpha <= 52) {
                            DecodedString ds;
                            uint64_t va = 0;
                            size_t cpl = tl < sizeof ds.text - 1 ? tl : sizeof ds.text - 1;
                            memset(&ds, 0, sizeof ds);
                            ds.off = start; ds.len = (int)run_len;
                            ds.key = (uint8_t)bk2[0]; ds.kind = DEOBF_STR_XOR_MULTI;
                            ds.va = binary_off_to_va(b, start, &va) ? va : 0;
                            for (t = 0; t < cpl; t++)
                                ds.text[t] = (char)(b->data[start + t] ^ (uint8_t)bk2[t & 1u]);
                            ds.text[cpl] = '\0';
                            push_str(r, &ds);
                            continue;
                        }
                    }
                }
                /* Fallback 2: single-byte ADD/SUB Caesar cipher (strictly gated) */
                {
                    int best_d = 0, best_ds = -1;
                    for (k = 1; k < 256; k++) {
                        int scd = 0, good = 0, alpha = 0, vowels = 0;
                        uint8_t fl = (uint8_t)(b->data[start + run_len - 1] - (uint8_t)k);
                        size_t tl = run_len - (fl == 0 ? 1 : 0);
                        if (!is_print_u8(fl) && fl != 0) continue;
                        if (tl < 12) continue;
                        for (t = 0; t < tl; t++) {
                            uint8_t pc = (uint8_t)(b->data[start + t] - (uint8_t)k);
                            if (!is_print_u8(pc)) { scd = -1; break; }
                            if (isalnum(pc) || pc == ' ' || pc == ':' || pc == '/' || pc == '.') good++;
                            if (isalpha(pc)) {
                                alpha++;
                                scd += 2;
                                if (strchr("aeiouAEIOU", (int)pc)) { vowels++; scd += 1; }
                            } else if (pc == ' ') scd += 3;
                        }
                        if (scd >= 0 && alpha >= 6 && good * 10 >= (int)tl * 9 &&
                            vowels * 100 / alpha >= 24 && vowels * 100 / alpha <= 52 && scd > best_ds) {
                            best_ds = scd; best_d = k;
                        }
                    }
                    if (best_d > 0) {
                        DecodedString ds;
                        uint64_t va = 0;
                        uint8_t fl = (uint8_t)(b->data[start + run_len - 1] - (uint8_t)best_d);
                        size_t tl = run_len - (fl == 0 ? 1 : 0);
                        size_t cpl = tl < sizeof ds.text - 1 ? tl : sizeof ds.text - 1;
                        memset(&ds, 0, sizeof ds);
                        ds.off = start; ds.len = (int)run_len;
                        ds.key = (uint8_t)best_d; ds.kind = DEOBF_STR_ADD;
                        ds.va = binary_off_to_va(b, start, &va) ? va : 0;
                        for (t = 0; t < cpl; t++)
                            ds.text[t] = (char)(b->data[start + t] - (uint8_t)best_d);
                        ds.text[cpl] = '\0';
                        push_str(r, &ds);
                        continue;
                    }
                }
                /* Fallback 3: 4-byte repeating XOR key (runs >= 16 bytes, top-4 per lane
                   jointly scored on case consistency & English/URL bigrams) */
                if (run_len >= 16 && run_len <= 512) {
                    static const uint8_t FREQ4[26] = {
                        9,1,3,4,12,2,2,6,7,1,1,4,2,7,8,2,1,6,6,10,3,1,2,1,2,0
                    };
                    bool ok4[4][256];
                    int topk[4][4];
                    int tops[4][4];
                    int lane4, i0, i1, i2, i3, m;
                    int best_k4[4] = { -1, -1, -1, -1 }, best_joint = -1;
                    size_t last_lane4 = (run_len - 1) & 3u;
                    for (lane4 = 0; lane4 < 4; lane4++) {
                        for (m = 0; m < 4; m++) { topk[lane4][m] = -1; tops[lane4][m] = -1; }
                        for (k = 1; k < 256; k++) ok4[lane4][k] = true;
                        ok4[lane4][0] = false;
                        for (t = (size_t)lane4; t + 1 < run_len; t += 4) {
                            uint8_t by = b->data[start + t];
                            for (k = 1; k < 256; k++)
                                if (ok4[lane4][k] && !is_print_u8((uint8_t)(by ^ (uint8_t)k))) ok4[lane4][k] = false;
                        }
                        if ((size_t)lane4 == last_lane4) {
                            uint8_t lby = b->data[start + run_len - 1];
                            for (k = 1; k < 256; k++) {
                                uint8_t lp = (uint8_t)(lby ^ (uint8_t)k);
                                if (ok4[lane4][k] && !is_print_u8(lp) && lp != 0) ok4[lane4][k] = false;
                            }
                        }
                        for (k = 1; k < 256; k++) {
                            int sc4 = 0, good4 = 0, cnt4 = 0;
                            if (!ok4[lane4][k]) continue;
                            for (t = (size_t)lane4; t + 1 < run_len; t += 4) {
                                uint8_t pc = (uint8_t)(b->data[start + t] ^ (uint8_t)k);
                                cnt4++;
                                if (isalnum(pc) || pc == ' ' || pc == ':' || pc == '/' || pc == '.' || pc == '-' || pc == '_') good4++;
                                if (isalpha(pc)) sc4 += FREQ4[tolower(pc) - 'a'] + (islower(pc) ? 1 : 0);
                                else if (pc == ' ') sc4 += 6;
                                else if (isdigit(pc)) sc4 += 2;
                                else if (pc == ':' || pc == '/' || pc == '.') sc4 += 2;
                            }
                            if ((size_t)lane4 == last_lane4 &&
                                (uint8_t)(b->data[start + run_len - 1] ^ (uint8_t)k) == 0) sc4 += 6;
                            if (cnt4 >= 3 && good4 * 10 >= cnt4 * 9) {
                                for (m = 0; m < 4; m++) {
                                    if (sc4 > tops[lane4][m]) {
                                        int sh;
                                        for (sh = 3; sh > m; sh--) {
                                            tops[lane4][sh] = tops[lane4][sh - 1];
                                            topk[lane4][sh] = topk[lane4][sh - 1];
                                        }
                                        tops[lane4][m] = sc4;
                                        topk[lane4][m] = k;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    for (i0 = 0; i0 < 4 && topk[0][i0] > 0; i0++)
                    for (i1 = 0; i1 < 4 && topk[1][i1] > 0; i1++)
                    for (i2 = 0; i2 < 4 && topk[2][i2] > 0; i2++)
                    for (i3 = 0; i3 < 4 && topk[3][i3] > 0; i3++) {
                        int ck[4] = { topk[0][i0], topk[1][i1], topk[2][i2], topk[3][i3] };
                        char tmp[513];
                        int alpha = 0, vowels = 0, good = 0, jsc, lower = 0, upper = 0;
                        size_t last_idx = run_len - 1, tl;
                        uint8_t fl;
                        if (ck[0] <= 0 || ck[1] <= 0 || ck[2] <= 0 || ck[3] <= 0) continue;
                        if (ck[0] == ck[2] && ck[1] == ck[3]) continue;
                        fl = (uint8_t)(b->data[start + last_idx] ^ (uint8_t)ck[last_idx & 3u]);
                        if (fl != 0 && !is_print_u8(fl)) continue;
                        tl = run_len - (fl == 0 ? 1 : 0);
                        if (tl >= sizeof tmp) continue;
                        jsc = tops[0][i0] + tops[1][i1] + tops[2][i2] + tops[3][i3];
                        for (t = 0; t < tl; t++) {
                            uint8_t pc = (uint8_t)(b->data[start + t] ^ (uint8_t)ck[t & 3u]);
                            tmp[t] = (char)pc;
                            if (isalnum(pc) || pc == ' ' || pc == ':' || pc == '/' || pc == '.' || pc == '-' || pc == '_') good++;
                            if (isalpha(pc)) {
                                alpha++;
                                if (islower(pc)) lower++;
                                else upper++;
                                if (strchr("aeiouAEIOU", (int)pc)) vowels++;
                            }
                        }
                        tmp[tl] = '\0';
                        if (alpha < 8 || good * 10 < (int)tl * 9) continue;
                        if (vowels * 100 / alpha < 24 || vowels * 100 / alpha > 52) continue;
                        /* Reward case consistency and common English/URL/path motifs */
                        if (lower > upper * 3 || upper > lower * 3) jsc += 18;
                        if (strstr(tmp, "://")) jsc += 60;
                        if (strstr(tmp, "http")) jsc += 35;
                        if (strstr(tmp, " the ") || strstr(tmp, "ing") || strstr(tmp, "tion")) jsc += 25;
                        if (strstr(tmp, ".com") || strstr(tmp, ".exe") || strstr(tmp, ".dll") || strstr(tmp, ".example")) jsc += 25;
                        /* Penalize awkward punctuation adjacent to letters like "e:r" */
                        for (t = 1; t + 1 < tl; t++) {
                            if (tmp[t] == ':' && tmp[t + 1] != '/' && tmp[t + 1] != ' ' && !isdigit((unsigned char)tmp[t + 1]))
                                jsc -= 18;
                            if (tmp[t] == '/' && isalpha((unsigned char)tmp[t - 1]) && tmp[t - 1] != ':' && isalpha((unsigned char)tmp[t + 1]) &&
                                strstr(tmp, "://") && t < (size_t)(strstr(tmp, "://") - tmp))
                                jsc -= 10;
                        }
                        if (jsc > best_joint) {
                            best_joint = jsc;
                            best_k4[0] = ck[0]; best_k4[1] = ck[1]; best_k4[2] = ck[2]; best_k4[3] = ck[3];
                        }
                    }
                    if (best_k4[0] > 0) {
                        DecodedString ds;
                        uint64_t va = 0;
                        size_t last_idx = run_len - 1;
                        uint8_t fl = (uint8_t)(b->data[start + last_idx] ^ (uint8_t)best_k4[last_idx & 3u]);
                        size_t tl = run_len - (fl == 0 ? 1 : 0);
                        size_t cpl = tl < sizeof ds.text - 1 ? tl : sizeof ds.text - 1;
                        memset(&ds, 0, sizeof ds);
                        ds.off = start; ds.len = (int)run_len;
                        ds.key = (uint8_t)best_k4[0]; ds.kind = DEOBF_STR_XOR_MULTI;
                        ds.va = binary_off_to_va(b, start, &va) ? va : 0;
                        for (t = 0; t < cpl; t++)
                            ds.text[t] = (char)(b->data[start + t] ^ (uint8_t)best_k4[t & 3u]);
                        ds.text[cpl] = '\0';
                        push_str(r, &ds);
                    }
                }
            }
        }
    }
}

static void scan_xor_runs(const BinaryFile *b, DeobfResults *r) {
    int si, ran = 0;
    for (si = 0; si < b->nsec; si++) {
        const BinSection *s = &b->secs[si];
        size_t lo, hi;
        if ((s->flags & BIN_SEC_EXEC) || !s->file_size) continue;
        if (s->file_off > (uint64_t)b->len) continue;
        lo = (size_t)s->file_off;
        hi = s->file_size > (uint64_t)(b->len - lo) ? b->len : lo + (size_t)s->file_size;
        if (lo < hi) { scan_xor_runs_range(b, r, lo, hi); ran = 1; }
    }
    /* RAW synthetic section is flagged EXEC and sectionless inputs have
       no ranges at all: with no data section to scan, scan everything
       (the printable/vowel gates still guard against code-byte FPs). */
    if (!ran) scan_xor_runs_range(b, r, 0, b->len);
}

/* ---------------- ARM64 XOR stub (word pattern) ---------------- */
static int64_t sext9(uint32_t v) { return (v & 0x100u) ? (int64_t)v - 512 : (int64_t)v; }
static void scan_arm_stub(const BinaryFile *b, DeobfResults *r) {
    int si;
    if (b->arch != ARCH_ARM64 && b->arch != ARCH_ARM) return;
    for (si = 0; si < b->nsec; si++) {
        const BinSection *s = &b->secs[si];
        size_t end, i;
        if (!(s->flags & BIN_SEC_EXEC) || !s->file_size) continue;
        if (s->file_off > (uint64_t)b->len) continue;
        end = s->file_size > (uint64_t)(b->len - (size_t)s->file_off)
                  ? b->len : (size_t)s->file_off + (size_t)s->file_size;
        i = ((size_t)s->file_off + 3) & ~(size_t)3;
        if (i < (size_t)s->file_off) i = end; /* align-up overflow: skip section */
        for (; i + 12 <= end; i += 4) {
            uint32_t w0 = word_at(b, i), w1 = word_at(b, i + 4), w2 = word_at(b, i + 8);
            int rt, rn, rm, keyreg;
            uint32_t key = 0;
            int have_key = 0, len = -1, steps;
            uint64_t loop_va = s->vaddr + (uint64_t)(i - s->file_off);
            uint64_t buf_va = 0;
            size_t buf_off = 0;
            /* ldrb wT,[xB,#imm] : size00 111001 opc01 */
            if (!((((w0 >> 24) & 0x3Fu) == 0x39u) && (((w0 >> 30) & 3u) == 0u) &&
                  (((w0 >> 22) & 3u) == 1u))) continue;
            /* eor wT,wT,wK (shifted reg, imm6=0, N=0) */
            if (!((((w1 >> 24) & 0x1Fu) == 0x0Au) && (((w1 >> 29) & 3u) == 2u) &&
                  (((w1 >> 10) & 0x3Fu) == 0u) && (((w1 >> 21) & 1u) == 0u))) continue;
            rt = w0 & 31; rn = (w0 >> 5) & 31; rm = (w1 >> 16) & 31;
            if ((int)(w1 & 31u) != rt || (int)((w1 >> 5) & 31u) != rt) continue;
            /* strb wT,[xB],#1 post-index (unscaled class, imm9=1, idx=01) */
            if (!((((w2 >> 24) & 0x3Fu) == 0x38u) && (((w2 >> 10) & 3u) == 1u) &&
                  sext9((w2 >> 12) & 0x1FFu) == 1 && (int)(w2 & 31u) == rt &&
                  (int)((w2 >> 5) & 31u) == rn)) continue;
            /* backward branch within next 4 words back to the ldrb */
            {
                int found = 0;
                for (steps = 3; steps <= 5; steps++) {
                    size_t bo = i + (size_t)steps * 4;
                    Insn bins;
                    if (bo + 4 > end || bo < i) break;
                    disasm_at(b, bo, s->vaddr + (uint64_t)(bo - s->file_off), &bins);
                    if (bins.is_branch && bins.has_target && bins.target == loop_va) { found = 1; break; }
                    if (bins.is_branch) break;
                }
                if (!found) continue;
            }
            /* key: movz wK,#imm before the loop (scan back <=16 words) */
            keyreg = rm;
            {
                int back;
                for (back = 1; back <= 16; back++) {
                    size_t bo;
                    uint32_t pw;
                    if ((size_t)back * 4 > i - (size_t)s->file_off) break;
                    bo = i - (size_t)back * 4;
                    if (bo + 4 > end) break;
                    pw = word_at(b, bo);
                    if ((((pw >> 23) & 0x3Fu) == 0x25u) && (((pw >> 29) & 3u) == 2u) &&
                        ((int)(pw & 31u) == keyreg)) {
                        /* byte-xor key: only the unshifted (hw=0) form applies */
                        if (((pw >> 21) & 3) == 0) {
                            key = (pw >> 5) & 0xFFFFu;
                            have_key = (key != 0 && key < 256);
                        }
                        break;
                    }
                    /* length candidate: movz/mov wN,#imm (any reg) */
                    if (len < 0 && (((pw >> 23) & 0x3Fu) == 0x25u) &&
                        (((pw >> 29) & 3u) == 2u) && (((pw >> 21) & 3u) == 0u)) {
                        uint32_t imm = (pw >> 5) & 0xFFFFu;
                        if (imm >= 4 && imm <= 65536) len = (int)imm;
                    }
                }
            }
            if (!have_key) continue;
            /* buffer: adrp xB,page ; add xB,xB,#imm before the loop */
            {
                int back;
                for (back = 1; back <= 16; back++) {
                    size_t bo;
                    uint32_t pw, aw;
                    uint64_t page;
                    int64_t imm21;
                    if ((size_t)back * 4 > i - (size_t)s->file_off) break;
                    bo = i - (size_t)back * 4;
                    if (bo + 8 > end) break;
                    pw = word_at(b, bo);       /* candidate adrp */
                    aw = word_at(b, bo + 4);   /* candidate add */
                    if ((pw & 0x9F000000u) != 0x90000000u) continue;
                    if ((int)(pw & 31u) != rn) continue;
                    if ((((aw >> 24) & 0x1Fu) != 0x11u) || (((aw >> 30) & 1u) != 0) ||
                        (((aw >> 29) & 1u) != 0)) continue;
                    if ((int)(aw & 31u) != rn || (int)((aw >> 5) & 31u) != rn) continue;
                    imm21 = (int64_t)((aw >> 10) & 0xFFFu) << (((aw >> 22) & 3u) ? 12 : 0);
                    {
                        uint64_t pva = s->vaddr + (uint64_t)(bo - s->file_off);
                        int64_t lo = (int64_t)(((pw >> 5) & 0x7FFFFu) << 2 | ((pw >> 29) & 3u));
                        if (lo & (1 << 20)) lo -= (1 << 21);
                        page = (pva & ~0xFFFULL) + (uint64_t)(lo * 4096);
                        buf_va = page + (uint64_t)imm21;
                    }
                    break;
                }
            }
            if (!buf_va) continue;
            if (!binary_va_to_off(b, buf_va, &buf_off)) continue;
            /* dedup */
            {
                int dup = 0, di2;
                for (di2 = 0; di2 < r->nstrs; di2++)
                    if (r->strs[di2].kind == DEOBF_STR_STUB && r->strs[di2].va == buf_va) dup = 1;
                if (dup) continue;
            }
            if (len < 0) {
                size_t q = buf_off;
                while (q < b->len && (int)(q - buf_off) < 4096) {
                    uint8_t plain = (uint8_t)(b->data[q] ^ (uint8_t)key);
                    if (is_print_u8(plain)) q++;
                    else if (plain == 0) { q++; break; }
                    else break;
                }
                len = (int)(q - buf_off);
            }
            if (len < 4 || buf_off + (size_t)len > b->len) continue;
            {
                int text_len = len, vi, cpl;
                DecodedString ds;
                if ((uint8_t)(b->data[buf_off + (size_t)len - 1] ^ (uint8_t)key) == 0) text_len = len - 1;
                for (vi = 0; vi < text_len; vi++)
                    if (!is_print_u8((uint8_t)(b->data[buf_off + (size_t)vi] ^ (uint8_t)key))) break;
                if (vi != text_len || text_len < 4) continue;
                memset(&ds, 0, sizeof ds);
                ds.off = buf_off; ds.va = buf_va; ds.len = len;
                ds.key = (uint8_t)key; ds.kind = DEOBF_STR_STUB;
                cpl = text_len < (int)sizeof ds.text - 1 ? text_len : (int)sizeof ds.text - 1;
                for (vi = 0; vi < cpl; vi++) ds.text[vi] = (char)(b->data[buf_off + (size_t)vi] ^ (uint8_t)key);
                ds.text[cpl] = '\0';
                push_str(r, &ds);
            }
        }
    }
}

/* ---------------- anti-debug literal scan ---------------- */
static void scan_antidebug_literals(const BinaryFile *b, DeobfResults *r) {
    static const char *const NEEDLES[] = {
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
        "ZwQueryInformationProcess", "OutputDebugString", "VMware", "VirtualBox",
        "VBox", "hypervisor", "vbox", "QEMU", "qemu", "Sandboxie", "Wireshark",
        "procmon", "x64dbg", "ollydbg", "idapro", "ghidra",
        "vboxguest", "vmtoolsd", "frida", "PT_DENY_ATTACH", "P_TRACED",
        "NtGlobalFlag", "BeingDebugged", "radare2", "Cuckoo",
        "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", NULL
    };
    int i;
    for (i = 0; NEEDLES[i]; i++) {
        size_t nl = strlen(NEEDLES[i]);
        size_t at = 0;
        while ((at = analysis_find_bytes(b, (const uint8_t *)NEEDLES[i], nl, at, false)) != SIZE_MAX) {
            uint64_t va = 0;
            char note[96];
            binary_off_to_va(b, at, &va);
            snprintf(note, sizeof note, "anti-analysis string: %s", NEEDLES[i]);
            add_ann(r, at, va, ANN_ANTIDEBUG, note);
            at += nl;
        }
    }
    /* PEB BeingDebugged byte access: mov rax/rcx, gs:[0x60] (64-bit)
       and mov eax, fs:[0x30] (32-bit) */
    {
        static const uint8_t peb64a[] = { 0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00 };
        static const uint8_t peb64c[] = { 0x65, 0x48, 0x8B, 0x0C, 0x25, 0x60, 0x00, 0x00, 0x00 };
        static const uint8_t peb32[] = { 0x64, 0xA1, 0x30, 0x00, 0x00, 0x00 };
        static const struct { const uint8_t *pat; size_t len; const char *note; } PATS[] = {
            { peb64a, sizeof peb64a, "PEB access gs:[0x60] (BeingDebugged)" },
            { peb64c, sizeof peb64c, "PEB access gs:[0x60] (BeingDebugged)" },
            { peb32, sizeof peb32, "PEB access fs:[0x30] (BeingDebugged, 32-bit)" }
        };
        size_t pi;
        for (pi = 0; pi < sizeof PATS / sizeof PATS[0]; pi++) {
            size_t at = 0;
            while ((at = analysis_find_bytes(b, PATS[pi].pat, PATS[pi].len, at, false)) != SIZE_MAX) {
                uint64_t va = 0;
                binary_off_to_va(b, at, &va);
                add_ann(r, at, va, ANN_ANTIDEBUG, PATS[pi].note);
                at += PATS[pi].len;
            }
        }
    }
}

/* ---------------- control-flow flattening recovery ---------------- */
typedef struct { long long state; uint64_t target; } StateMap;
static bool block_state_set(const BinaryFile *b, const CfgBlock *blk, const char *sig, long long *out_val) {
    size_t coff = blk->off;
    uint64_t cva = blk->va;
    int i, found = 0;
    long long val = 0;
    for (i = 0; i < blk->ninsn; i++) {
        Insn ins;
        int step = disasm_at(b, coff, cva, &ins);
        if (step < 1) step = 1;
        if (!strcmp(ins.mnemonic, "mov") || !strcmp(ins.mnemonic, "movz")) {
            char f1[96], f2[96];
            long long v;
            op_first(&ins, f1, sizeof f1);
            op_second(&ins, f2, sizeof f2);
            if (!strcmp(f1, sig) && parse_imm(f2, &v)) { val = v; found = 1; }
        }
        coff += (size_t)step;
        cva += (uint64_t)step;
    }
    if (found) *out_val = val;
    return found != 0;
}
static bool block_has_state_cmp(const BinaryFile *b, const CfgBlock *blk, const char *sig) {
    size_t coff = blk->off;
    uint64_t cva = blk->va;
    int i;
    for (i = 0; i < blk->ninsn; i++) {
        Insn ins;
        int step = disasm_at(b, coff, cva, &ins);
        if (step < 1) step = 1;
        if (!strcmp(ins.mnemonic, "cmp")) {
            char f1[96];
            op_first(&ins, f1, sizeof f1);
            if (!strcmp(f1, sig)) return true;
        }
        coff += (size_t)step;
        cva += (uint64_t)step;
    }
    return false;
}

static void scan_flatten(const BinaryFile *b, DeobfResults *r) {
    BinFunction *funcs = NULL;
    int nfunc = analysis_functions(b, &funcs), fi;
    int ncand;
    if (nfunc < 0) nfunc = 0;
    /* candidates: discovered functions (capped: adversarial inputs can
       yield tens of thousands of call-target "functions", each costing
       a CFG build), plus each executable section start (covers
       stripped/RAW images with no symbols or entry) */
    if (nfunc > 2048) nfunc = 2048;
    ncand = nfunc + b->nsec;
    for (fi = 0; fi < ncand; fi++) {
        BinFunction cand;
        const BinFunction *fn;
        if (fi < nfunc) {
            fn = &funcs[fi];
        } else {
            const BinSection *s = &b->secs[fi - nfunc];
            int dup = 0, dj;
            if (!(s->flags & BIN_SEC_EXEC) || s->file_size < 32) continue;
            for (dj = 0; dj < nfunc; dj++)
                if (funcs[dj].addr == s->vaddr) dup = 1;
            if (dup) continue;
            memset(&cand, 0, sizeof cand);
            cand.addr = s->vaddr;
            cand.off = (size_t)s->file_off;
            cand.size = s->file_size;
            fn = &cand;
        }
        CfgBlock *blks = NULL;
        int nblk, i, j, D = -1, best_indeg = 0;
        int *indeg = NULL;
        char sig[96];
        StateMap *map = NULL;
        int nmap = 0, map_cap = 0;
        bool *is_disp = NULL, *visited = NULL;
        FlattenInfo *flat = NULL;
        int *order_idx = NULL;
        if (fn->size < 32) continue;
        nblk = cfg_build(b, fn->addr, fn->size, &blks);
        if (nblk < 6) { free(blks); continue; }
        indeg = (int *)calloc((size_t)nblk, sizeof(int));
        if (!indeg) { free(blks); continue; }
        for (i = 0; i < nblk; i++) {
            if (blks[i].succ1 >= 0 && blks[i].succ1 != i) indeg[blks[i].succ1]++;
            if (blks[i].succ2 >= 0 && blks[i].succ2 != i) indeg[blks[i].succ2]++;
        }
        for (i = 0; i < nblk; i++)
            if (indeg[i] > best_indeg) { best_indeg = indeg[i]; D = i; }
        free(indeg);
        if (D < 0 || best_indeg < 3) { free(blks); continue; }
        /* dispatcher walk: cmp-state/je pairs, following fall/jump chain */
        sig[0] = '\0';
        is_disp = (bool *)calloc((size_t)nblk, sizeof(bool));
        if (!is_disp) { free(blks); continue; }
        {
            int cur = D, guard = 0;
            while (cur >= 0 && cur < nblk && !is_disp[cur] && guard++ < nblk + 4) {
                size_t coff;
                uint64_t cva;
                int k;
                is_disp[cur] = true;
                coff = blks[cur].off;
                cva = blks[cur].va;
                for (k = 0; k < blks[cur].ninsn; k++) {
                    Insn ins;
                    int step = disasm_at(b, coff, cva, &ins);
                    if (step < 1) step = 1;
                    if (!strcmp(ins.mnemonic, "cmp")) {
                        char f1[96], f2[96];
                        long long v;
                        op_first(&ins, f1, sizeof f1);
                        if (sig[0] == '\0') snprintf(sig, sizeof sig, "%s", f1);
                        op_second(&ins, f2, sizeof f2);
                        /* peek next insn: conditional branch? */
                        {
                            Insn nx;
                            size_t noff = coff + (size_t)step;
                            uint64_t nva = cva + (uint64_t)step;
                            if (noff < b->len && disasm_at(b, noff, nva, &nx) >= 1 &&
                                nx.is_branch && !nx.is_call && nx.has_target &&
                                parse_imm(f2, &v) && !strcmp(f1, sig)) {
                                if (nmap >= map_cap) {
                                    int nc = map_cap ? map_cap * 2 : 32;
                                    StateMap *nm = (StateMap *)realloc(map, (size_t)nc * sizeof(StateMap));
                                    if (!nm) break;
                                    map = nm; map_cap = nc;
                                }
                                map[nmap].state = v;
                                map[nmap].target = nx.target;
                                nmap++;
                            }
                        }
                    }
                    coff += (size_t)step;
                    cva += (uint64_t)step;
                }
                if (blks[cur].term == TERM_FALL) {
                    int nb = cfg_block_at(blks, nblk, blks[cur].va + blks[cur].bytes);
                    cur = (nb > cur) ? nb : -1;
                } else if (blks[cur].term == TERM_JMP || blks[cur].term == TERM_JCC) {
                    int nb = blks[cur].succ1;
                    if (nb >= 0 && nb < nblk && block_has_state_cmp(b, &blks[nb], sig)) cur = nb;
                    else if (blks[cur].succ2 >= 0 && block_has_state_cmp(b, &blks[blks[cur].succ2], sig))
                        cur = blks[cur].succ2;
                    else cur = -1;
                } else break;
            }
        }
        if (nmap < 2 || sig[0] == '\0') { free(is_disp); free(map); free(blks); continue; }
        /* recover execution order from the entry block */
        flat = (FlattenInfo *)calloc(1, sizeof *flat);
        visited = (bool *)calloc((size_t)nblk, sizeof(bool));
        order_idx = (int *)malloc((size_t)nblk * sizeof(int));
        if (!flat || !visited || !order_idx) {
            free(flat); free(visited); free(order_idx);
            free(is_disp); free(map); free(blks);
            continue;
        }
        flat->func_addr = fn->addr;
        flat->func_off = fn->off;
        flat->dispatcher_va = blks[D].va;
        flat->nblocks = nblk;
        {
            int cur = cfg_block_at(blks, nblk, fn->addr);
            int steps = 0;
            if (cur < 0) cur = 0;
            while (cur >= 0 && cur < nblk && steps++ < 10000) {
                long long sv;
                int ti = -1, tj;
                uint64_t tgt = 0;
                if (!block_state_set(b, &blks[cur], sig, &sv)) break;
                for (tj = 0; tj < nmap; tj++)
                    if (map[tj].state == sv) { tgt = map[tj].target; break; }
                if (!tgt) break;
                ti = cfg_block_at(blks, nblk, tgt);
                if (ti < 0 || ti >= nblk) break;
                if (visited[ti]) break; /* loop closed */
                visited[ti] = true;
                order_idx[flat->norder] = ti;
                flat->norder++;
                cur = ti;
                if (blks[cur].term == TERM_RET) break;
            }
        }
        if (flat->norder >= 2) {
            flat->order = (uint64_t *)malloc((size_t)flat->norder * sizeof(uint64_t));
            flat->order_state = (int *)malloc((size_t)flat->norder * sizeof(int));
            if (flat->order && flat->order_state) {
                for (j = 0; j < flat->norder; j++) {
                    long long sv = 0;
                    flat->order[j] = blks[order_idx[j]].va;
                    /* recompute the state that selected this block */
                    {
                        int pi;
                        for (pi = 0; pi < nmap; pi++)
                            if (map[pi].target == flat->order[j]) { sv = map[pi].state; break; }
                    }
                    flat->order_state[j] = (int)sv;
                }
                /* dead = not visited, not dispatcher, not entry */
                {
                    int entry_blk = cfg_block_at(blks, nblk, fn->addr);
                    uint64_t *dead = (uint64_t *)malloc((size_t)nblk * sizeof(uint64_t));
                    if (dead) {
                        int nd = 0, bi2;
                        for (bi2 = 0; bi2 < nblk; bi2++) {
                            if (visited[bi2] || is_disp[bi2] || bi2 == entry_blk) continue;
                            dead[nd++] = blks[bi2].va;
                        }
                        flat->dead = dead;
                        flat->ndead = nd;
                    }
                }
                {
                    FlattenInfo *na = (FlattenInfo *)realloc(r->flats, (size_t)(r->nflats + 1) * sizeof(FlattenInfo));
                    if (na) {
                        r->flats = na;
                        r->flats[r->nflats++] = *flat;
                    } else {
                        free(flat->order); free(flat->order_state); free(flat->dead);
                    }
                }
            } else {
                free(flat->order); free(flat->order_state); free(flat->dead);
            }
        }
        free(flat);
        free(visited);
        free(order_idx);
        free(is_disp);
        free(map);
        free(blks);
    }
    free(funcs);
}

/* ---------------- orchestration ---------------- */
static int cmp_str_off(const void *pa, const void *pb) {
    const DecodedString *a = (const DecodedString *)pa, *c = (const DecodedString *)pb;
    if (a->off != c->off) return a->off < c->off ? -1 : 1;
    return a->kind - c->kind;
}
static void dedup_strings(DeobfResults *r) {
    int i, w = 0;
    if (r->nstrs <= 1) return;
    qsort(r->strs, (size_t)r->nstrs, sizeof(DecodedString), cmp_str_off);
    for (i = 0; i < r->nstrs; i++) {
        if (w > 0 && r->strs[i].off == r->strs[w - 1].off &&
            r->strs[i].kind == r->strs[w - 1].kind) {
            /* Back-to-back stack strings share cluster start off; keep distinct texts. */
            if (r->strs[i].kind == DEOBF_STR_STACK &&
                strcmp(r->strs[i].text, r->strs[w - 1].text) != 0) {
                r->strs[w++] = r->strs[i];
            }
            continue;
        }
        /* same off, different kind: stub (kind 0) sorts first and wins */
        if (w > 0 && r->strs[i].off == r->strs[w - 1].off) continue;
        r->strs[w++] = r->strs[i];
    }
    r->nstrs = w;
}

bool deobf_analyze(const BinaryFile *b, DeobfResults *out) {
    SweepCtx ctx;
    if (!out) return false;
    /* Forgiving reset (out may be uninitialized); callers reusing a
       filled struct must deobf_free() it first (scalpel_run_deobf does). */
    memset(out, 0, sizeof *out);
    if (!b || !b->data) return false;
    memset(&ctx, 0, sizeof ctx);
    ctx.r = out;
    ctx.b = b;
    sweep_exec_deobf(b, &ctx, 2000000);
    scan_stack_x86(b, out);
    if (b->arch == ARCH_ARM64 || b->arch == ARCH_ARM) {
        scan_stack_arm64(b, out);
        scan_arm_stub(b, out);
    }
    scan_xor_runs(b, out);
    scan_antidebug_literals(b, out);
    scan_flatten(b, out);
    dedup_strings(out);
    return true;
}

void deobf_free(DeobfResults *r) {
    int i;
    if (!r) return;
    free(r->strs); r->strs = NULL; r->nstrs = 0; r->str_cap = 0;
    free(r->annots); r->annots = NULL; r->nannots = 0; r->annot_cap = 0;
    free(r->hashes); r->hashes = NULL; r->nhashes = 0; r->hash_cap = 0;
    for (i = 0; i < r->nflats; i++) {
        free(r->flats[i].order);
        free(r->flats[i].order_state);
        free(r->flats[i].dead);
    }
    free(r->flats); r->flats = NULL; r->nflats = 0;
}

/* ---------------- reusable first-party byte decoders ---------------- */
static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62; /* accept base64url too */
    if (c == '/' || c == '_') return 63;
    return -1;
}

size_t deobf_decode_base64(const char *src, size_t src_len, uint8_t *out, size_t out_cap) {
    size_t i = 0, o = 0;
    uint32_t acc = 0;
    int bits = 0;
    if (!src || !out || out_cap == 0) return 0;
    for (i = 0; i < src_len; i++) {
        unsigned char c = (unsigned char)src[i];
        int v;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (c == '=') break;
        v = b64_val(c);
        if (v < 0) return 0; /* strict: reject non-base64 noise */
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o < out_cap) out[o++] = (uint8_t)((acc >> bits) & 0xFFu);
            else return o;
        }
    }
    return o;
}

static int hex_nibble(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

size_t deobf_decode_hex(const char *src, size_t src_len, uint8_t *out, size_t out_cap) {
    size_t i = 0, o = 0;
    if (!src || !out || out_cap == 0) return 0;
    if (src_len >= 2 && src[0] == '0' && (src[1] == 'x' || src[1] == 'X')) i = 2;
    while (i < src_len) {
        int hi, lo;
        while (i < src_len && (src[i] == ' ' || src[i] == '\t' || src[i] == ':' || src[i] == '-')) i++;
        if (i + 1 >= src_len) break;
        hi = hex_nibble((unsigned char)src[i]);
        lo = hex_nibble((unsigned char)src[i + 1]);
        if (hi < 0 || lo < 0) return 0;
        if (o < out_cap) out[o++] = (uint8_t)((hi << 4) | lo);
        else return o;
        i += 2;
    }
    return o;
}

size_t deobf_decode_url(const char *src, size_t src_len, uint8_t *out, size_t out_cap) {
    size_t i = 0, o = 0;
    if (!src || !out || out_cap == 0) return 0;
    while (i < src_len && o < out_cap) {
        if (src[i] == '%' && i + 2 < src_len) {
            int hi = hex_nibble((unsigned char)src[i + 1]);
            int lo = hex_nibble((unsigned char)src[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out[o++] = (uint8_t)((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out[o++] = (uint8_t)src[i++];
    }
    return o;
}

void deobf_decode_xor(const uint8_t *src, size_t len, const uint8_t *key, size_t key_len, uint8_t *out) {
    size_t i;
    if (!src || !out || !key || key_len == 0) return;
    for (i = 0; i < len; i++) out[i] = (uint8_t)(src[i] ^ key[i % key_len]);
}

void deobf_decode_add(const uint8_t *src, size_t len, uint8_t delta, uint8_t *out) {
    size_t i;
    if (!src || !out) return;
    for (i = 0; i < len; i++) out[i] = (uint8_t)(src[i] - delta);
}
