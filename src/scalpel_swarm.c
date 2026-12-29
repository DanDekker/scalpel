/* scalpel_swarm.c - Autonomous 8-phase reverse-engineering, malware hunting,
   key/crypto/lock discovery, deobf/Base64 IOC escalation, call-path reachability,
   sandboxed dynamic emulation, attack-chain synthesis & evidence-based audit.
   Non-blocking, frame-paced, purely headless C99. */
#include "scalpel_swarm.h"
#include "scalpel_state.h"
#include "scalpel_emu.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

static bool ci_contains(const char *hay, const char *needle) {
    size_t nl;
    if (!hay || !needle || !needle[0]) return false;
    nl = strlen(needle);
    for (; *hay; hay++) {
        size_t i = 0;
        while (i < nl && hay[i] &&
               tolower((unsigned char)hay[i]) == tolower((unsigned char)needle[i]))
            i++;
        if (i == nl) return true;
    }
    return false;
}

/* Deduplicate only on exact (va, category, title) so multiple distinct
   discoveries at the same function VA (e.g. two vuln sinks or secret + trap)
   are ALL preserved! */
static bool has_exact_finding(const CollabHub *h, uint64_t va, const char *cat, const char *title) {
    int i;
    for (i = 0; i < h->nfindings; i++) {
        const CollabFinding *f = &h->findings[i];
        if (f->va == va && (!cat || !strcmp(f->category, cat)) &&
            title && !strcmp(f->title, title))
            return true;
    }
    return false;
}

static bool swarm_add_finding(ScalpelState *sc, uint64_t va, uint64_t len,
                              const char *cat, int sev, int conf,
                              const char *title, const char *detail, const char *author) {
    if (!sc || !title || !title[0]) return false;
    if (has_exact_finding(&sc->collab, va, cat, title)) return false;
    if (collab_finding_add(&sc->collab, va, len, cat, sev, conf, title, detail, author)) {
        sc->swarm.findings_done++;
        return true;
    }
    return false;
}

static void swarm_add_comment(ScalpelState *sc, uint64_t va, const char *text, const char *author) {
    if (!sc || !va || !text || !text[0]) return;
    if (collab_get_comment(&sc->collab, va)) return; /* preserve existing human/agent note */
    if (collab_set_comment(&sc->collab, va, text, author))
        sc->swarm.comments_done++;
}

static void complete_tasks_near(ScalpelState *sc, uint64_t va, const char *agent_id, const char *res) {
    int i;
    CollabHub *h = &sc->collab;
    for (i = 0; i < h->ntasks; i++) {
        CollabTask *t = &h->tasks[i];
        if (t->status == TASK_DONE) continue;
        if ((va && t->target_va == va) || (!va && t->target_va == 0)) {
            snprintf(t->assignee, sizeof t->assignee, "%s", agent_id);
            t->status = TASK_DONE;
            if (res && res[0]) snprintf(t->result, sizeof t->result, "%s", res);
            h->rev++;
        }
    }
}

void scalpel_swarm_promote_func(ScalpelState *sc, int fn_idx) {
    int i;
    if (!sc || fn_idx < 0 || fn_idx >= sc->nfuncs) return;
    for (i = 0; i < sc->swarm.ntarget_funcs; i++)
        if (sc->swarm.target_funcs[i] == fn_idx) return;
    if (sc->swarm.ntarget_funcs < SWARM_MAX_TARGETS)
        sc->swarm.target_funcs[sc->swarm.ntarget_funcs++] = fn_idx;
}

static int find_func_idx_containing(const ScalpelState *sc, uint64_t va) {
    int lo = 0, hi, ans = -1;
    if (!sc || !sc->funcs || sc->nfuncs <= 0 || !va) return -1;
    hi = sc->nfuncs - 1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (sc->funcs[mid].addr <= va) { ans = mid; lo = mid + 1; }
        else hi = mid - 1;
    }
    if (ans < 0) return -1;
    if (va == sc->funcs[ans].addr) return ans;
    if (sc->funcs[ans].size && va - sc->funcs[ans].addr < sc->funcs[ans].size) return ans;
    return -1;
}

/* Walk incoming data xrefs to `va..va+span`, annotate the call/ref site, and
   promote every enclosing function straight into the priority target queue! */
static int link_and_promote_xrefs(ScalpelState *sc, uint64_t va, uint64_t span,
                                  const char *tag, const char *author) {
    XrefEdge buf[16];
    int n, i, promoted = 0;
    if (!sc || !va || sc->nxref_edges <= 0) return 0;
    if (span == 0) span = 1;
    n = analysis_xrefs_to(sc->xref_edges, sc->nxref_edges, va, span, buf, 16);
    for (i = 0; i < n && i < 16; i++) {
        int fi = find_func_idx_containing(sc, buf[i].from_va);
        char cmt[192];
        snprintf(cmt, sizeof cmt, "[%s] Ref -> %.120s (0x%llx)", author, tag, (unsigned long long)va);
        swarm_add_comment(sc, buf[i].from_va, cmt, author);
        if (fi >= 0) {
            scalpel_swarm_promote_func(sc, fi);
            promoted++;
        }
    }
    return promoted;
}

static bool string_has_ipv4(const char *s) {
    const char *p = s;
    while (*p) {
        if (isdigit((unsigned char)*p)) {
            int oct[4] = {0, 0, 0, 0}, k = 0;
            const char *q = p;
            bool ok = true;
            for (k = 0; k < 4; k++) {
                int v = 0, d = 0;
                while (isdigit((unsigned char)*q) && d < 4) { v = v * 10 + (*q - '0'); q++; d++; }
                if (d == 0 || d > 3 || v > 255) { ok = false; break; }
                oct[k] = v;
                if (k < 3) { if (*q != '.') { ok = false; break; } q++; }
            }
            if (ok && !isdigit((unsigned char)*q) && *q != '.') {
                if (!(oct[0] == 0) && !(oct[1] == 0 && oct[2] == 0 && oct[3] == 0))
                    return true;
            }
        }
        p++;
    }
    return false;
}

static bool string_has_aws_key(const char *s) {
    const char *p = strstr(s, "AKIA");
    while (p) {
        int k, ok = 1;
        for (k = 4; k < 20; k++) {
            unsigned char c = (unsigned char)p[k];
            if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) { ok = 0; break; }
        }
        if (ok) return true;
        p = strstr(p + 4, "AKIA");
    }
    return false;
}

static bool string_is_hex_key(const char *s) {
    size_t n = strlen(s), i;
    int uniq = 0;
    uint8_t seen[16];
    if (n != 32 && n != 40 && n != 64) return false;
    memset(seen, 0, sizeof seen);
    for (i = 0; i < n; i++) {
        int d = -1;
        if (s[i] >= '0' && s[i] <= '9') d = s[i] - '0';
        else if (s[i] >= 'a' && s[i] <= 'f') d = s[i] - 'a' + 10;
        else if (s[i] >= 'A' && s[i] <= 'F') d = s[i] - 'A' + 10;
        else return false;
        if (!seen[d]) { seen[d] = 1; uniq++; }
    }
    return uniq >= 8;
}

static bool string_is_jwt(const char *s) {
    const char *p = strstr(s, "eyJ");
    const char *d1, *d2;
    if (!p) return false;
    d1 = strchr(p + 3, '.');
    if (!d1 || d1 - p < 12) return false;
    d2 = strchr(d1 + 1, '.');
    return d2 && (d2 - d1 >= 12) && strlen(d2 + 1) >= 8;
}

static bool string_has_eth_wallet(const char *s) {
    const char *p = strstr(s, "0x");
    while (p) {
        int k, ok = 1;
        for (k = 2; k < 42; k++) {
            unsigned char c = (unsigned char)p[k];
            if (!isxdigit(c)) { ok = 0; break; }
        }
        if (ok && !isxdigit((unsigned char)p[42])) return true;
        p = strstr(p + 2, "0x");
    }
    return false;
}

static bool string_has_email(const char *s) {
    const char *at = strchr(s, '@');
    while (at) {
        if (at > s && isalnum((unsigned char)at[-1]) && at[1] && isalnum((unsigned char)at[1])) {
            const char *dot = strchr(at + 2, '.');
            if (dot && isalpha((unsigned char)dot[1]) && isalpha((unsigned char)dot[2]))
                return true;
        }
        at = strchr(at + 1, '@');
    }
    return false;
}

static bool string_has_telegram_token(const char *s) {
    const char *p = s;
    while (*p) {
        if (isdigit((unsigned char)*p)) {
            int d = 0;
            const char *q = p;
            while (isdigit((unsigned char)*q) && d < 14) { q++; d++; }
            if (d >= 8 && d <= 12 && q[0] == ':' && q[1] == 'A' && q[2] == 'A')
                return true;
        }
        p++;
    }
    return false;
}

/* Reusable secret / credential / IOC / persistence classifier shared by Hunter,
   Deobf escalation, Emulator runtime buffer scanning, and MCP tools. */
bool scalpel_classify_secret_ioc(const char *s, const char **out_cat,
                                 int *out_sev, const char **out_kind, bool *out_is_key) {
    const char *cat = NULL, *kind = NULL;
    int sev = 0;
    bool is_key = false;
    if (!s || strlen(s) < 5) return false;

    if (strstr(s, "BEGIN PRIVATE KEY") || strstr(s, "BEGIN RSA PRIVATE") ||
        strstr(s, "BEGIN EC PRIVATE") || strstr(s, "BEGIN OPENSSH") ||
        strstr(s, "BEGIN PGP PRIVATE")) {
        cat = "crypto"; sev = 4; kind = "Private cryptographic key (PEM)"; is_key = true;
    } else if (strstr(s, "BEGIN PUBLIC KEY") || strstr(s, "BEGIN CERTIFICATE") ||
               strstr(s, "ssh-ed25519 ") || strstr(s, "ssh-rsa ")) {
        cat = "crypto"; sev = 2; kind = "Public key / X.509 certificate"; is_key = true;
    } else if (string_has_aws_key(s) || strstr(s, "AIza") || strstr(s, "ghp_") ||
               strstr(s, "github_pat_") || strstr(s, "gho_") ||
               strstr(s, "sk-ant-") || strstr(s, "sk-proj-") ||
               strstr(s, "sk_live_") || strstr(s, "xoxb-") || strstr(s, "xoxp-") ||
               string_is_jwt(s) || string_has_telegram_token(s) ||
               ci_contains(s, "Authorization: Bearer ") || ci_contains(s, "Authorization: Basic ")) {
        cat = "vuln"; sev = 4; kind = "Hardcoded API key / cloud token"; is_key = true;
    } else if (ci_contains(s, "discord.com/api/webhooks") || ci_contains(s, "hooks.slack.com/services")) {
        cat = "malware"; sev = 4; kind = "Exfiltration webhook endpoint";
    } else if (ci_contains(s, "password=") || ci_contains(s, "passwd=") ||
               ci_contains(s, "api_key=") || ci_contains(s, "secret_key=") ||
               ci_contains(s, "aes_key") || ci_contains(s, "hmac_key") ||
               ci_contains(s, "master_key") || ci_contains(s, "private_key") ||
               ci_contains(s, "client_secret") || ci_contains(s, "access_token")) {
        cat = "vuln"; sev = 3; kind = "Credential / key material string"; is_key = true;
    } else if (string_is_hex_key(s)) {
        cat = "crypto"; sev = 3; kind = "Hex-encoded 128/160/256-bit key/digest"; is_key = true;
    } else if (ci_contains(s, "http://") || ci_contains(s, "https://") ||
               ci_contains(s, "ws://") || ci_contains(s, "wss://") ||
               ci_contains(s, "ftp://") || ci_contains(s, ".onion")) {
        cat = "malware"; sev = 3; kind = "Network URL / C2 endpoint";
    } else if (string_has_ipv4(s)) {
        cat = "malware"; sev = 2; kind = "IPv4 indicator";
    } else if (strstr(s, "\\\\.\\pipe\\")) {
        cat = "lock"; sev = 2; kind = "Windows named pipe IPC";
    } else if (strstr(s, "/bin/sh") || strstr(s, "/bin/bash") ||
               ci_contains(s, "cmd.exe") || ci_contains(s, "powershell") ||
               strstr(s, "LaunchAgents") || strstr(s, "LaunchDaemons") ||
               ci_contains(s, "CurrentVersion\\Run") || strstr(s, "/etc/crontab") ||
               strstr(s, "/etc/systemd") || strstr(s, "HKLM\\") || strstr(s, "HKCU\\") ||
               strstr(s, "/etc/shadow") || strstr(s, "/etc/passwd") || strstr(s, ".ssh/") ||
               ci_contains(s, "Login Data") || ci_contains(s, "wallet.dat") ||
               strstr(s, "DYLD_INSERT_LIBRARIES") || strstr(s, "LD_PRELOAD")) {
        cat = "malware"; sev = 3; kind = "Shell / persistence / sensitive target";
    } else if (string_has_eth_wallet(s)) {
        cat = "malware"; sev = 2; kind = "Ethereum/crypto wallet address";
    } else if (string_has_email(s)) {
        cat = "note"; sev = 1; kind = "Embedded email address";
    }

    if (!cat) return false;
    if (out_cat) *out_cat = cat;
    if (out_sev) *out_sev = sev;
    if (out_kind) *out_kind = kind;
    if (out_is_key) *out_is_key = is_key;
    return true;
}

/* Try decoding a string as Base64/Base64URL; returns true if it decoded to
   clean printable text containing a secret, IOC, command, or persistence marker. */
static bool try_decode_b64_ioc(const char *s, char *out_dec, size_t out_cap) {
    size_t sl, dn, k, printable = 0;
    uint8_t raw[192];
    const char *cat = NULL, *kind = NULL;
    int sev = 0;
    bool is_key = false;
    if (!s || !out_dec || out_cap < 8) return false;
    sl = strlen(s);
    if (sl < 12 || sl > 180) return false;
    /* Quick prefilter: Base64 tokens contain no spaces/punctuation except + / = _ - */
    for (k = 0; k < sl; k++) {
        unsigned char c = (unsigned char)s[k];
        if (!(isalnum(c) || c == '+' || c == '/' || c == '=' || c == '-' || c == '_'))
            return false;
    }
    dn = deobf_decode_base64(s, sl, raw, sizeof raw - 1);
    if (dn < 8) return false;
    for (k = 0; k < dn; k++) {
        if (raw[k] >= 32 && raw[k] < 127) printable++;
    }
    if (printable * 10 < dn * 9) return false;
    raw[dn] = '\0';
    if (!scalpel_classify_secret_ioc((const char *)raw, &cat, &sev, &kind, &is_key))
        return false;
    snprintf(out_dec, out_cap, "%s", (const char *)raw);
    return true;
}

/* Try decoding hex-encoded ASCII ("68747470..."), URL percent-encoded strings
   ("https%3A%2F%2F..."), or reversed IOC/shell strings ("moc.elpmaxe//:sptth"). */
static bool try_decode_obf_text_ioc(const char *s, char *out_dec, size_t out_cap,
                                    const char **out_enc_label) {
    size_t sl, dn, k, pr = 0;
    uint8_t raw[192];
    const char *cat = NULL, *kind = NULL;
    int sev = 0;
    bool is_key = false;
    if (!s || !out_dec || out_cap < 8) return false;
    sl = strlen(s);
    if (sl < 7 || sl > 180) return false;

    /* 1. Hex-encoded ASCII string (e.g. "68747470733a2f2f...") */
    if (sl >= 14 && (sl % 2) == 0) {
        bool all_hex = true;
        for (k = 0; k < sl; k++) {
            if (!isxdigit((unsigned char)s[k])) { all_hex = false; break; }
        }
        if (all_hex) {
            dn = deobf_decode_hex(s, sl, raw, sizeof raw - 1);
            if (dn >= 7) {
                for (k = 0; k < dn; k++) if (raw[k] >= 32 && raw[k] < 127) pr++;
                if (pr * 10 >= dn * 9) {
                    raw[dn] = '\0';
                    if (scalpel_classify_secret_ioc((const char *)raw, &cat, &sev, &kind, &is_key)) {
                        snprintf(out_dec, out_cap, "%s", (const char *)raw);
                        if (out_enc_label) *out_enc_label = "Hex";
                        return true;
                    }
                }
            }
        }
    }

    /* 2. URL percent-encoded string (contains %XX sequences) */
    if (strchr(s, '%')) {
        dn = deobf_decode_url(s, sl, raw, sizeof raw - 1);
        if (dn >= 7 && dn < sl) {
            raw[dn] = '\0';
            if (scalpel_classify_secret_ioc((const char *)raw, &cat, &sev, &kind, &is_key)) {
                snprintf(out_dec, out_cap, "%s", (const char *)raw);
                if (out_enc_label) *out_enc_label = "URL-encoded";
                return true;
            }
        }
    }

    /* 3. Reversed IOC / shell string ("moc.elpmaxe//:sptth", "exe.dmc", "hs/nib/") */
    if (sl >= 7 && sl < sizeof raw) {
        for (k = 0; k < sl; k++) raw[k] = (uint8_t)s[sl - 1 - k];
        raw[sl] = '\0';
        if ((strstr((const char *)raw, "http://") || strstr((const char *)raw, "https://") ||
             strstr((const char *)raw, "/bin/sh") || strstr((const char *)raw, "cmd.exe") ||
             strstr((const char *)raw, "powershell") || strstr((const char *)raw, "BEGIN PRIVATE KEY") ||
             strstr((const char *)raw, "AKIA"))) {
            if (scalpel_classify_secret_ioc((const char *)raw, &cat, &sev, &kind, &is_key)) {
                snprintf(out_dec, out_cap, "%s", (const char *)raw);
                if (out_enc_label) *out_enc_label = "Reversed";
                return true;
            }
        }
    }
    return false;
}

static bool find_bytes(const uint8_t *hay, size_t hay_len, size_t start,
                       const uint8_t *pat, size_t pat_len, size_t *out_off) {
    size_t i;
    if (!hay || !pat || pat_len == 0 || start + pat_len > hay_len) return false;
    for (i = start; i + pat_len <= hay_len; i++) {
        if (hay[i] == pat[0] && memcmp(hay + i, pat, pat_len) == 0) {
            *out_off = i;
            return true;
        }
    }
    return false;
}

static bool is_autogen_name(const char *name) {
    if (!name || !name[0]) return true;
    return !strncmp(name, "sub_", 4) || !strncmp(name, "func_", 5) ||
           !strncmp(name, "fn_", 3) || !strncmp(name, "loc_", 4);
}

static void append_tag(char *dst, size_t cap, const char *tag) {
    if (strstr(dst, tag)) return;
    if (dst[0]) snprintf(dst + strlen(dst), cap - strlen(dst), ", ");
    snprintf(dst + strlen(dst), cap - strlen(dst), "%s", tag);
}

/* Check if a string contains at least one finding matching category or title substr */
static int count_findings_match(const CollabHub *h, const char *cat, const char *title_sub) {
    int i, n = 0;
    for (i = 0; i < h->nfindings; i++) {
        const CollabFinding *f = &h->findings[i];
        if (cat && strcmp(f->category, cat) != 0) continue;
        if (title_sub && !ci_contains(f->title, title_sub) && !ci_contains(f->detail, title_sub)) continue;
        n++;
    }
    return n;
}

static uint64_t first_finding_va(const CollabHub *h, const char *cat, const char *title_sub) {
    int i;
    for (i = 0; i < h->nfindings; i++) {
        const CollabFinding *f = &h->findings[i];
        if (cat && strcmp(f->category, cat) != 0) continue;
        if (title_sub && !ci_contains(f->title, title_sub) && !ci_contains(f->detail, title_sub)) continue;
        if (f->va) return f->va;
    }
    return 0;
}

/* ---------------- Phase 1: Scout (Posture, Mitigations, Runtime/Packer/Lib FP) ---------------- */
static void fingerprint_runtime(const ScalpelState *sc, char *out, size_t cap) {
    size_t scan = sc->bin.len < (6u * 1024u * 1024u) ? sc->bin.len : (6u * 1024u * 1024u);
    size_t off = 0;
    int i;
    out[0] = '\0';

    if (find_bytes(sc->bin.data, scan, 0, (const uint8_t *)"UPX!", 4, &off) ||
        find_bytes(sc->bin.data, scan, 0, (const uint8_t *)"UPX0", 4, &off))
        append_tag(out, cap, "UPX-packed");
    if (find_bytes(sc->bin.data, scan, 0, (const uint8_t *)"go.buildid", 10, &off) ||
        find_bytes(sc->bin.data, scan, 0, (const uint8_t *)"runtime.main", 12, &off))
        append_tag(out, cap, "Go");
    if (find_bytes(sc->bin.data, scan, 0, (const uint8_t *)"rustc/", 6, &off) ||
        find_bytes(sc->bin.data, scan, 0, (const uint8_t *)"rust_panic", 10, &off))
        append_tag(out, cap, "Rust");
    if (find_bytes(sc->bin.data, scan, 0, (const uint8_t *)"swift_", 6, &off))
        append_tag(out, cap, "Swift");
    if (find_bytes(sc->bin.data, scan, 0, (const uint8_t *)"BSJB", 4, &off))
        append_tag(out, cap, ".NET/CLR");
    if (find_bytes(sc->bin.data, scan, 0, (const uint8_t *)"MEI\x0c\x0b\x0a", 6, &off))
        append_tag(out, cap, "PyInstaller");
    if (find_bytes(sc->bin.data, scan, 0, (const uint8_t *)"ELECTRON_RUN_AS_NODE", 20, &off))
        append_tag(out, cap, "Electron");
    if (find_bytes(sc->bin.data, scan, 0, (const uint8_t *)"OpenSSL ", 8, &off) ||
        find_bytes(sc->bin.data, scan, 0, (const uint8_t *)"EVP_EncryptInit", 15, &off))
        append_tag(out, cap, "OpenSSL");
    if (find_bytes(sc->bin.data, scan, 0, (const uint8_t *)"mbedtls_", 8, &off))
        append_tag(out, cap, "mbedTLS");
    if (find_bytes(sc->bin.data, scan, 0, (const uint8_t *)"libcurl", 7, &off) ||
        find_bytes(sc->bin.data, scan, 0, (const uint8_t *)"curl_easy_init", 14, &off))
        append_tag(out, cap, "libcurl");
    if (find_bytes(sc->bin.data, scan, 0, (const uint8_t *)"__stack_chk_fail", 16, &off))
        append_tag(out, cap, "Canary");
    if (find_bytes(sc->bin.data, scan, 0, (const uint8_t *)"_ZSt", 4, &off) ||
        find_bytes(sc->bin.data, scan, 0, (const uint8_t *)"__cxa_throw", 11, &off))
        append_tag(out, cap, "C++");

    for (i = 0; i < sc->bin.nsec; i++) {
        const char *sn = sc->bin.secs[i].name;
        if (strstr(sn, "__objc")) append_tag(out, cap, "ObjC");
        if (strstr(sn, ".gopclntab")) append_tag(out, cap, "Go");
        if (strstr(sn, "UPX")) append_tag(out, cap, "UPX-packed");
        if (strstr(sn, ".vmp")) append_tag(out, cap, "VMProtect");
        if (strstr(sn, "themida")) append_tag(out, cap, "Themida");
        if (strstr(sn, ".aspack")) append_tag(out, cap, "ASPack");
    }
    if (!out[0]) snprintf(out, cap, "Native %s", binary_arch_name(sc->bin.arch));
}

static void step_scout(ScalpelState *sc) {
    SwarmState *sw = &sc->swarm;
    IntelCtx ic;
    BinaryTriage tr;
    int i, planned = 0;
    char msg[280], ttl[96], det[256];

    collab_agent_register(&sc->collab, "scout", "Scout", "triage",
                          "mitigations,packing,runtime,imports,metadata", sc->bin.entry);
    collab_agent_heartbeat(&sc->collab, "scout", AGENT_WORKING, sc->bin.entry, 0);

    fingerprint_runtime(sc, sw->runtime_fp, sizeof sw->runtime_fp);
    scalpel_intel_ctx(sc, &ic);
    memset(&tr, 0, sizeof tr);
    intel_triage(&ic, &tr);

    if (tr.packer_hint[0] || strstr(sw->runtime_fp, "UPX") || strstr(sw->runtime_fp, "PyInstaller") ||
        strstr(sw->runtime_fp, "VMProtect") || strstr(sw->runtime_fp, "Themida")) {
        snprintf(ttl, sizeof ttl, "Packer / bundle detected: %s",
                 tr.packer_hint[0] ? tr.packer_hint : sw->runtime_fp);
        snprintf(det, sizeof det, "Binary carries %s signatures - original payload may be compressed or protected.",
                 sw->runtime_fp);
        swarm_add_finding(sc, sc->bin.entry, 0, "obfuscation", 3, 95, ttl, det, "scout");
    }
    if (tr.entry_anomaly && sc->bin.entry) {
        snprintf(ttl, sizeof ttl, "Entry-point anomaly @ 0x%llx", (unsigned long long)sc->bin.entry);
        snprintf(det, sizeof det, "Entry VA 0x%llx does not lie inside an executable section (possible stub/packer).",
                 (unsigned long long)sc->bin.entry);
        swarm_add_finding(sc, sc->bin.entry, 0, "obfuscation", 3, 90, ttl, det, "scout");
    }
    if (sc->bin.pdb_path[0]) {
        snprintf(ttl, sizeof ttl, "PDB debug path leaked: %.52s", sc->bin.pdb_path);
        snprintf(det, sizeof det, "Embedded CodeView PDB path may reveal author/build environment: %s", sc->bin.pdb_path);
        swarm_add_finding(sc, sc->bin.entry, 0, "note", 1, 95, ttl, det, "scout");
    }
    if (sc->bin.rpath[0] && (strstr(sc->bin.rpath, "/tmp") || strstr(sc->bin.rpath, "."))) {
        snprintf(ttl, sizeof ttl, "Suspicious RPATH/RUNPATH: %.52s", sc->bin.rpath);
        snprintf(det, sizeof det, "Search path '%s' may allow library hijacking.", sc->bin.rpath);
        swarm_add_finding(sc, sc->bin.entry, 0, "vuln", 2, 85, ttl, det, "scout");
    }

    for (i = 0; i < sc->bin.nsec; i++) {
        const BinSection *s = &sc->bin.secs[i];
        bool rwx = (s->flags & (BIN_SEC_WRITE | BIN_SEC_EXEC)) == (BIN_SEC_WRITE | BIN_SEC_EXEC);
        if (rwx && s->mem_size > 0) {
            snprintf(ttl, sizeof ttl, "RWX section %s (writable + executable)", s->name[0] ? s->name : "<unnamed>");
            snprintf(det, sizeof det, "Section %s at 0x%llx (size 0x%llx) is both W+X (self-modifying/shellcode risk).",
                     s->name, (unsigned long long)s->vaddr, (unsigned long long)s->mem_size);
            swarm_add_finding(sc, s->vaddr, s->mem_size, "vuln", 3, 95, ttl, det, "scout");
            swarm_add_comment(sc, s->vaddr, "[Scout] RWX section (W+X): inspect for unpacking or shellcode", "scout");
            sw->vulns_done++;
        }
    }
    if (tr.likely_packed) {
        uint64_t pva = sc->bin.entry;
        size_t max_blk = 0;
        double max_e = 0.0;
        int b;
        for (b = 0; b < sc->entropy.nblocks; b++) {
            if (sc->entropy.blocks[b] > max_e) { max_e = sc->entropy.blocks[b]; max_blk = (size_t)b * 256; }
        }
        binary_off_to_va(&sc->bin, max_blk, &pva);
        snprintf(ttl, sizeof ttl, "High-entropy packed/encrypted region (%.2f bits/B)", tr.max_entropy);
        snprintf(det, sizeof det, "Binary max entropy %.2f (avg %.2f) indicates packing, compression, or encrypted payload.",
                 tr.max_entropy, tr.avg_entropy);
        swarm_add_finding(sc, pva, 256, "obfuscation", 3, 85, ttl, det, "scout");
    }
    if (tr.nsusp_apis > 0) {
        char apis[192];
        int k;
        apis[0] = '\0';
        for (k = 0; k < tr.nsusp_apis && k < 8; k++) {
            if (k > 0) snprintf(apis + strlen(apis), sizeof apis - strlen(apis), ", ");
            snprintf(apis + strlen(apis), sizeof apis - strlen(apis), "%s", tr.suspicious_apis[k]);
        }
        snprintf(ttl, sizeof ttl, "%d sensitive/dangerous APIs imported", tr.nsusp_apis);
        snprintf(det, sizeof det, "Notable imports/APIs: %s%s", apis, tr.nsusp_apis > 8 ? " ..." : "");
        swarm_add_finding(sc, sc->bin.entry, 0, "malware", tr.nsusp_apis >= 3 ? 3 : 2, 85, ttl, det, "scout");
    }
    if (tr.overall_risk >= 40) {
        snprintf(ttl, sizeof ttl, "Security posture: %s (risk %d/100)", tr.verdict, tr.overall_risk);
        snprintf(det, sizeof det, "FP:%s | NX:%s PIE:%s Canary:%s RELRO:%s Fortify:%s CET:%s CFG:%s Signed:%s | %d funcs.",
                 sw->runtime_fp, tr.has_nx ? "on" : "OFF", tr.has_pie ? "on" : "off",
                 tr.has_canary ? "on" : "off",
                 tr.has_full_relro ? "full" : (tr.has_relro ? "part" : "off"),
                 tr.has_fortify ? "on" : "off", tr.has_cet ? "on" : "off",
                 tr.has_cfg ? "on" : "off",
                 tr.is_signed ? "yes" : "no", tr.total_funcs);
        swarm_add_finding(sc, sc->bin.entry, 0, "note", tr.overall_risk >= 70 ? 3 : 2, 85, ttl, det, "scout");
    }
    snprintf(sw->import_hash, sizeof sw->import_hash, "%s", tr.import_hash);
    sw->overlay_off = tr.overlay_off;
    sw->overlay_size = tr.overlay_size;
    if (tr.elf_exec_stack) {
        snprintf(ttl, sizeof ttl, "Executable stack enabled (PT_GNU_STACK PF_X)");
        snprintf(det, sizeof det, "ELF requests an executable stack (-z execstack), disabling hardware NX on stack memory.");
        swarm_add_finding(sc, sc->bin.entry, 0, "vuln", 3, 95, ttl, det, "scout");
        sw->vulns_done++;
    }
    if (tr.overlay_size >= 64) {
        snprintf(ttl, sizeof ttl, "Trailing overlay data (%llu bytes, H=%.2f)",
                 (unsigned long long)tr.overlay_size, tr.overlay_entropy);
        snprintf(det, sizeof det, "File has %llu bytes appended past the last section @ off 0x%llx (entropy %.2f) - inspect for dropper/config payload.",
                 (unsigned long long)tr.overlay_size, (unsigned long long)tr.overlay_off, tr.overlay_entropy);
        swarm_add_finding(sc, 0, tr.overlay_size,
                          tr.overlay_entropy >= 7.0 ? "obfuscation" : "malware",
                          tr.overlay_entropy >= 7.0 ? 3 : 2, 90, ttl, det, "scout");
    }
    if (tr.compiler_hint[0])
        append_tag(sw->runtime_fp, sizeof sw->runtime_fp, tr.compiler_hint);

    planned = collab_auto_plan(&sc->collab, &tr, &sc->deobf, sc->deobf_ran, "scout");

    sw->ntarget_funcs = 0;
    for (i = 0; i < tr.ntop_targets && sw->ntarget_funcs < 12; i++) {
        int fi = find_func_idx_containing(sc, tr.top_targets[i].addr);
        if (fi >= 0) scalpel_swarm_promote_func(sc, fi);
    }
    for (i = 0; i < sc->nfuncs && sw->ntarget_funcs < 8; i++)
        scalpel_swarm_promote_func(sc, i);

    snprintf(msg, sizeof msg, "Triage [%s]: risk %d/100 (%s), %d funcs, %d strings, %d tasks queued",
             sw->runtime_fp, tr.overall_risk, tr.verdict, sc->nfuncs, sc->nstrings, planned);
    collab_msg_send(&sc->collab, "scout", "*", "finding", sc->bin.entry, msg);
    collab_agent_heartbeat(&sc->collab, "scout", AGENT_ACTIVE, sc->bin.entry, 0);

    {
        int emu_n = sw->ntarget_funcs < 6 ? sw->ntarget_funcs : 6;
        if (emu_n == 0 && sc->bin.entry) emu_n = 1;
        /* 1 scout + 4 hunter + 1 deobf + 1 correlator + ntarget reverser + emu_n + 1 synth + 1 auditor */
        sw->total_steps = 1 + 4 + 1 + 1 + sw->ntarget_funcs + emu_n + 1 + 1;
    }
    sw->phase = SWARM_HUNTER;
    sw->step_idx = 0;
    snprintf(sw->activity, sizeof sw->activity, "Hunter scanning keys, secrets, Base64 payloads & IOCs...");
}

/* ---------------- Phase 2: Hunter (Keys/B64/IOCs, ALL Crypto, Locks, Deep Carving + Xref Link) ---------------- */
static void step_hunter_keys_and_iocs(ScalpelState *sc) {
    SwarmState *sw = &sc->swarm;
    int i, found = 0, blob_found = 0, promoted = 0;
    uint64_t last_va = sc->bin.entry;
    char ttl[96], det[256], cmt[192], b64_dec[192];

    collab_agent_register(&sc->collab, "hunter", "Hunter", "hunter",
                          "keys,b64,crypto,locks,iocs,carving,xref-link", sc->bin.entry);
    collab_agent_heartbeat(&sc->collab, "hunter", AGENT_WORKING, sc->bin.entry, 0);

    for (i = 0; i < sc->nstrings && found < 48; i++) {
        const BinString *bs = &sc->strings[i];
        const char *s = bs->text;
        uint64_t va = bs->va;
        const char *cat = NULL, *kind = NULL;
        int sev = 0;
        bool is_key = false;
        if (!s || strlen(s) < 5) continue;
        if (!va) binary_off_to_va(&sc->bin, bs->off, &va);

        if (scalpel_classify_secret_ioc(s, &cat, &sev, &kind, &is_key)) {
            snprintf(ttl, sizeof ttl, "%s: \"%.44s\"", kind, s);
            snprintf(det, sizeof det, "String at off 0x%zx (VA 0x%llx): \"%.160s\"",
                     bs->off, (unsigned long long)va, s);
            if (swarm_add_finding(sc, va, (uint64_t)bs->len, cat, sev, is_key ? 90 : 85, ttl, det, "hunter")) {
                snprintf(cmt, sizeof cmt, "[Hunter] %s: \"%.92s\"", kind, s);
                swarm_add_comment(sc, va, cmt, "hunter");
                promoted += link_and_promote_xrefs(sc, va, (uint64_t)bs->len, kind, "hunter");
                last_va = va ? va : last_va;
                if (is_key) sw->keys_done++;
                else if (!strcmp(cat, "lock")) sw->locks_done++;
                else sw->iocs_done++;
                found++;
            }
        } else if (try_decode_b64_ioc(s, b64_dec, sizeof b64_dec)) {
            scalpel_classify_secret_ioc(b64_dec, &cat, &sev, &kind, &is_key);
            if (sev < 3) sev = 3;
            snprintf(ttl, sizeof ttl, "Base64-encoded %s: \"%.34s\"", kind ? kind : "payload", b64_dec);
            snprintf(det, sizeof det, "Encoded @ off 0x%zx (VA 0x%llx): \"%.64s\" -> \"%.120s\"",
                     bs->off, (unsigned long long)va, s, b64_dec);
            if (swarm_add_finding(sc, va, (uint64_t)bs->len, cat ? cat : "obfuscation", sev, 92, ttl, det, "hunter")) {
                snprintf(cmt, sizeof cmt, "[Hunter] Base64 -> \"%.96s\"", b64_dec);
                swarm_add_comment(sc, va, cmt, "hunter");
                promoted += link_and_promote_xrefs(sc, va, (uint64_t)bs->len, "base64-ioc", "hunter");
                last_va = va ? va : last_va;
                sw->b64_decoded_done++;
                sw->decoded_iocs_done++;
                if (is_key) sw->keys_done++;
                else sw->iocs_done++;
                found++;
            }
        } else {
            const char *elbl = NULL;
            if (try_decode_obf_text_ioc(s, b64_dec, sizeof b64_dec, &elbl)) {
                scalpel_classify_secret_ioc(b64_dec, &cat, &sev, &kind, &is_key);
                if (sev < 3) sev = 3;
                snprintf(ttl, sizeof ttl, "%s %s: \"%.32s\"", elbl ? elbl : "Encoded", kind ? kind : "IOC", b64_dec);
                snprintf(det, sizeof det, "%s string @ off 0x%zx (VA 0x%llx): \"%.64s\" -> \"%.120s\"",
                         elbl ? elbl : "Encoded", bs->off, (unsigned long long)va, s, b64_dec);
                if (swarm_add_finding(sc, va, (uint64_t)bs->len, cat ? cat : "obfuscation", sev, 92, ttl, det, "hunter")) {
                    snprintf(cmt, sizeof cmt, "[Hunter] %s -> \"%.96s\"", elbl ? elbl : "Decoded", b64_dec);
                    swarm_add_comment(sc, va, cmt, "hunter");
                    promoted += link_and_promote_xrefs(sc, va, (uint64_t)bs->len, elbl ? elbl : "encoded-ioc", "hunter");
                    last_va = va ? va : last_va;
                    sw->decoded_iocs_done++;
                    if (is_key) sw->keys_done++;
                    else sw->iocs_done++;
                    found++;
                }
            }
        }
    }

    /* Hunt code-referenced high-entropy 32-byte binary key/IV blobs in non-exec sections! */
    for (i = 0; i < sc->nxref_edges && blob_found < 10; i++) {
        const XrefEdge *e = &sc->xref_edges[i];
        size_t off = 0;
        const BinSection *sec;
        double ent;
        int printable = 0, k;
        if (e->kind != XREF_DATA) continue;
        if (!binary_va_to_off(&sc->bin, e->to_va, &off) || off + 32 > sc->bin.len) continue;
        sec = binary_section_at_off(&sc->bin, off);
        if (!sec || (sec->flags & BIN_SEC_EXEC)) continue;
        for (k = 0; k < 32; k++) {
            uint8_t b = sc->bin.data[off + (size_t)k];
            if (b >= 32 && b < 127) printable++;
        }
        if (printable >= 24) continue;
        ent = shannon_entropy(sc->bin.data + off, 32);
        if (ent >= 4.2) {
            char hx[48];
            int p = 0;
            for (k = 0; k < 12; k++)
                p += snprintf(hx + p, sizeof hx - (size_t)p, "%02x", sc->bin.data[off + (size_t)k]);
            snprintf(ttl, sizeof ttl, "High-entropy key/IV blob @ 0x%llx (H=%.2f)",
                     (unsigned long long)e->to_va, ent);
            snprintf(det, sizeof det, "32B non-ASCII data referenced from code VA 0x%llx, entropy %.2f, prefix %s...",
                     (unsigned long long)e->from_va, ent, hx);
            if (swarm_add_finding(sc, e->to_va, 32, "crypto", 3, 82, ttl, det, "hunter")) {
                snprintf(cmt, sizeof cmt, "[Hunter] Possible key/IV blob (H=%.2f, ref by 0x%llx)",
                         ent, (unsigned long long)e->from_va);
                swarm_add_comment(sc, e->to_va, cmt, "hunter");
                promoted += link_and_promote_xrefs(sc, e->to_va, 32, "key/IV blob", "hunter");
                sw->keys_done++;
                blob_found++;
            }
        }
    }

    collab_agent_heartbeat(&sc->collab, "hunter", AGENT_WORKING, last_va, 0);
    if (found + blob_found > 0) {
        char m[192];
        snprintf(m, sizeof m, "Located %d key/blob(s), %d IOC(s), %d Base64 secret(s); promoted %d referencing func ref(s)",
                 sw->keys_done, sw->iocs_done, sw->b64_decoded_done, promoted);
        collab_msg_send(&sc->collab, "hunter", "*", "finding", last_va, m);
    }
    snprintf(sw->activity, sizeof sw->activity, "Hunter scanning ALL crypto tables, OIDs, curves & HW crypto...");
}

static void step_hunter_crypto(ScalpelState *sc) {
    static const uint8_t AES_SBOX[16]     = { 0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76 };
    static const uint8_t AES_ISBOX[16]    = { 0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb };
    static const uint8_t AES_RCON[10]     = { 0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36 };
    static const uint8_t SM4_SBOX[12]     = { 0xd6,0x90,0xe9,0xfe,0xcc,0xe1,0x3d,0xb7,0x16,0xb6,0x14,0xc2 };
    static const uint8_t DES_SP1[12]      = { 14,4,13,1,2,15,11,8,3,10,6,12 };
    static const uint8_t SHA1_IV_BE[8]    = { 0x67,0x45,0x23,0x01,0xef,0xcd,0xab,0x89 };
    static const uint8_t SHA256_IV_LE[8]  = { 0x67,0xe6,0x09,0x6a,0x85,0xae,0x67,0xbb };
    static const uint8_t SHA256_IV_BE[8]  = { 0x6a,0x09,0xe6,0x67,0xbb,0x67,0xae,0x85 };
    static const uint8_t SHA256_K_LE[8]   = { 0x98,0x2f,0x8a,0x42,0x91,0x44,0x37,0x71 };
    static const uint8_t SHA256_K_BE[8]   = { 0x42,0x8a,0x2f,0x98,0x71,0x37,0x44,0x91 };
    static const uint8_t SHA512_IV_BE[8]  = { 0x6a,0x09,0xe6,0x67,0xf3,0xbc,0xc9,0x08 };
    static const uint8_t SHA512_IV_LE[8]  = { 0x08,0xc9,0xbc,0xf3,0x67,0xe6,0x09,0x6a };
    static const uint8_t CHACHA32[]       = "expand 32-byte k";
    static const uint8_t CHACHA16[]       = "expand 16-byte k";
    static const uint8_t BLOWFISH_P[8]    = { 0x24,0x3f,0x6a,0x88,0x85,0xa3,0x08,0xd3 };
    static const uint8_t TEA_LE[4]        = { 0xb9,0x79,0x37,0x9e };
    static const uint8_t TEA_BE[4]        = { 0x9e,0x37,0x79,0xb9 };
    static const uint8_t MD5_IV[8]        = { 0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef };
    static const uint8_t CRC32_TBL[8]     = { 0x00,0x00,0x00,0x00,0x96,0x30,0x07,0x77 };
    static const uint8_t RSA_OID[11]      = { 0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01 };
    static const uint8_t EC_OID[9]        = { 0x06,0x07,0x2a,0x86,0x48,0xce,0x3d,0x02,0x01 };
    static const uint8_t SECP256K1[8]     = { 0x79,0xbe,0x66,0x7e,0xf9,0xdc,0xbb,0xac };
    static const uint8_t B64_TBL[]        = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    static const uint8_t B58_TBL[]        = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    static const struct { const char *name; const uint8_t *pat; size_t len; int sev; } SIGS[] = {
        { "AES S-box table",              AES_SBOX,     sizeof AES_SBOX,     2 },
        { "AES Inverse S-box table",      AES_ISBOX,    sizeof AES_ISBOX,    2 },
        { "AES key-schedule Rcon",        AES_RCON,     sizeof AES_RCON,     2 },
        { "SM4 block cipher S-box",       SM4_SBOX,     sizeof SM4_SBOX,     2 },
        { "DES S-box permutation",        DES_SP1,      sizeof DES_SP1,      2 },
        { "SHA-1 initial vector",         SHA1_IV_BE,   sizeof SHA1_IV_BE,   1 },
        { "SHA-256 initial vector",       SHA256_IV_LE, sizeof SHA256_IV_LE, 1 },
        { "SHA-256 initial vector",       SHA256_IV_BE, sizeof SHA256_IV_BE, 1 },
        { "SHA-256 round constants",      SHA256_K_LE,  sizeof SHA256_K_LE,  1 },
        { "SHA-256 round constants",      SHA256_K_BE,  sizeof SHA256_K_BE,  1 },
        { "SHA-512 initial vector",       SHA512_IV_BE, sizeof SHA512_IV_BE, 1 },
        { "SHA-512 initial vector",       SHA512_IV_LE, sizeof SHA512_IV_LE, 1 },
        { "ChaCha20/Salsa20 256-bit sig", CHACHA32,     16,                  2 },
        { "ChaCha20/Salsa20 128-bit sig", CHACHA16,     16,                  2 },
        { "Blowfish P-array constant",    BLOWFISH_P,   sizeof BLOWFISH_P,   2 },
        { "TEA/XTEA delta 0x9e3779b9",    TEA_LE,       sizeof TEA_LE,       2 },
        { "TEA/XTEA delta 0x9e3779b9",    TEA_BE,       sizeof TEA_BE,       2 },
        { "MD5/SHA-1 IV constant",        MD5_IV,       sizeof MD5_IV,       1 },
        { "CRC32 IEEE lookup table",      CRC32_TBL,    sizeof CRC32_TBL,    1 },
        { "RSA ASN.1 DER PKCS OID",       RSA_OID,      sizeof RSA_OID,      3 },
        { "ECDSA/ECC ASN.1 DER OID",      EC_OID,       sizeof EC_OID,       3 },
        { "secp256k1 ECC curve Gx",       SECP256K1,    sizeof SECP256K1,    3 },
        { "Base64 encoding alphabet",     B64_TBL,      64,                  1 },
        { "Base58 Bitcoin alphabet",      B58_TBL,      58,                  2 }
    };
    SwarmState *sw = &sc->swarm;
    size_t scan_len = sc->bin.len < (16u * 1024u * 1024u) ? sc->bin.len : (16u * 1024u * 1024u);
    size_t si;
    int found = 0, hw_crypto = 0, idx_i, promoted = 0;
    uint64_t last_va = sc->bin.entry;

    /* Find up to 3 distinct occurrences per signature (not just the first!) */
    for (si = 0; si < sizeof SIGS / sizeof SIGS[0]; si++) {
        size_t pos = 0, off = 0;
        int hits = 0;
        while (hits < 3 && find_bytes(sc->bin.data, scan_len, pos, SIGS[si].pat, SIGS[si].len, &off)) {
            uint64_t va = 0;
            char ttl[96], det[256], cmt[192];
            binary_off_to_va(&sc->bin, off, &va);
            snprintf(ttl, sizeof ttl, "Crypto: %s", SIGS[si].name);
            snprintf(det, sizeof det, "Matched %zu-byte signature for %s at off 0x%zx (VA 0x%llx).",
                     SIGS[si].len, SIGS[si].name, off, (unsigned long long)va);
            if (swarm_add_finding(sc, va, (uint64_t)SIGS[si].len, "crypto", SIGS[si].sev, 95, ttl, det, "hunter")) {
                snprintf(cmt, sizeof cmt, "[Hunter] %s", SIGS[si].name);
                swarm_add_comment(sc, va, cmt, "hunter");
                promoted += link_and_promote_xrefs(sc, va, (uint64_t)SIGS[si].len, SIGS[si].name, "hunter");
                last_va = va ? va : last_va;
                sw->crypto_done++;
                found++;
            }
            hits++;
            pos = off + SIGS[si].len;
        }
    }

    for (idx_i = 0; idx_i < sc->nidx && hw_crypto < 10; idx_i++) {
        Insn ins;
        if (disasm_at(&sc->bin, sc->idx[idx_i].off, sc->idx[idx_i].va, &ins) < 1) continue;
        if (!strncmp(ins.text, "aes", 3) || !strncmp(ins.text, "sha256", 6) ||
            !strncmp(ins.text, "sha1", 4) || !strncmp(ins.text, "pclmul", 6) ||
            !strncmp(ins.text, "pmull", 5)) {
            char ttl[96], det[256], cmt[192];
            int fi = find_func_idx_containing(sc, sc->idx[idx_i].va);
            snprintf(ttl, sizeof ttl, "Hardware crypto instruction: %.48s", ins.text);
            snprintf(det, sizeof det, "CPU hardware cryptography instruction '%s' at VA 0x%llx.",
                     ins.text, (unsigned long long)sc->idx[idx_i].va);
            if (swarm_add_finding(sc, sc->idx[idx_i].va, (uint64_t)ins.len, "crypto", 2, 95, ttl, det, "hunter")) {
                snprintf(cmt, sizeof cmt, "[Hunter] Hardware crypto: %s", ins.text);
                swarm_add_comment(sc, sc->idx[idx_i].va, cmt, "hunter");
                if (fi >= 0) { scalpel_swarm_promote_func(sc, fi); promoted++; }
                last_va = sc->idx[idx_i].va;
                sw->crypto_done++;
                hw_crypto++;
            }
        }
    }

    /* Pure-code & data magic constant scan (table-less TEA/FNV-1a/ChaCha/SHA/CRC/Murmur3/VMXh) */
    {
        IntelCtx ic;
        MagicConstHit hits[24];
        int nh, hi;
        scalpel_intel_ctx(sc, &ic);
        nh = intel_scan_magic_constants(&ic, hits, 24);
        for (hi = 0; hi < nh; hi++) {
            char ttl[96], det[256], cmt[192];
            int fi = hits[hi].func_va ? find_func_idx_containing(sc, hits[hi].func_va) : -1;
            const char *fcat = !strcmp(hits[hi].category, "vm") ? "malware"
                             : !strcmp(hits[hi].category, "debug") ? "note" : "crypto";
            int fsev = !strcmp(hits[hi].category, "vm") ? 3
                     : !strcmp(hits[hi].category, "debug") ? 1 : 2;
            snprintf(ttl, sizeof ttl, "Magic const 0x%08x: %.44s", hits[hi].value, hits[hi].name);
            snprintf(det, sizeof det, "%s constant 0x%08x (%s) found in %s @ off 0x%zx (VA 0x%llx).",
                     hits[hi].category, hits[hi].value, hits[hi].name,
                     hits[hi].in_code ? "executable code" : "data section",
                     hits[hi].off, (unsigned long long)hits[hi].va);
            if (swarm_add_finding(sc, hits[hi].va, 4, fcat, fsev, 90, ttl, det, "hunter")) {
                snprintf(cmt, sizeof cmt, "[Hunter] Magic: %s (0x%08x)", hits[hi].name, hits[hi].value);
                swarm_add_comment(sc, hits[hi].va, cmt, "hunter");
                if (fi >= 0) { scalpel_swarm_promote_func(sc, fi); promoted++; }
                else promoted += link_and_promote_xrefs(sc, hits[hi].va, 4, hits[hi].name, "hunter");
                last_va = hits[hi].va ? hits[hi].va : last_va;
                sw->magic_done++;
                if (!strcmp(fcat, "crypto")) sw->crypto_done++;
                found++;
            }
        }
    }

    if (found + hw_crypto > 0) {
        char m[192];
        snprintf(m, sizeof m, "Detected %d crypto/magic hit(s) and %d HW crypto site(s); promoted %d func ref(s)",
                 found, hw_crypto, promoted);
        collab_msg_send(&sc->collab, "hunter", "*", "finding", last_va, m);
    }
    snprintf(sw->activity, sizeof sw->activity, "Hunter scanning mutexes, pipes, OS locks & atomics...");
}

static void step_hunter_locks(ScalpelState *sc) {
    static const char *const LOCK_APIS[] = {
        "pthread_mutex_lock", "pthread_mutex_trylock", "pthread_mutex_init",
        "pthread_rwlock_wrlock", "pthread_rwlock_rdlock", "pthread_cond_wait",
        "pthread_spin_lock", "sem_wait", "sem_open", "flock",
        "os_unfair_lock", "dispatch_semaphore", "OSSpinLock", "objc_sync_enter",
        "CreateMutexA", "CreateMutexW", "OpenMutexA", "OpenMutexW",
        "EnterCriticalSection", "InitializeCriticalSection", "AcquireSRWLock",
        "WaitForSingleObject", "CreateSemaphore", "CreateEvent",
        "CreateNamedPipe", "ConnectNamedPipe",
        "InterlockedCompareExchange", "__cxa_guard_acquire", "sync.(*Mutex)"
    };
    SwarmState *sw = &sc->swarm;
    int i, found = 0, atomic_hits = 0;
    uint64_t last_va = sc->bin.entry;
    char ttl[96], det[256], cmt[192];

    for (i = 0; i < sc->bin.nsym && found < 20; i++) {
        const BinSymbol *sym = &sc->bin.syms[i];
        size_t k;
        if (!sym->name[0]) continue;
        for (k = 0; k < sizeof LOCK_APIS / sizeof LOCK_APIS[0]; k++) {
            if (ci_contains(sym->name, LOCK_APIS[k])) {
                bool is_malware_mutex = ci_contains(sym->name, "CreateMutex") ||
                                        ci_contains(sym->name, "OpenMutex") ||
                                        ci_contains(sym->name, "NamedPipe");
                uint64_t site_va = sym->addr ? sym->addr : sc->bin.entry;
                int xi;
                for (xi = 0; xi < sc->nxref_edges; xi++) {
                    if (sym->addr && sc->xref_edges[xi].to_va == sym->addr) {
                        int fi = find_func_idx_containing(sc, sc->xref_edges[xi].from_va);
                        site_va = sc->xref_edges[xi].from_va;
                        if (fi >= 0) scalpel_swarm_promote_func(sc, fi);
                        break;
                    }
                }
                snprintf(ttl, sizeof ttl, "%s: %s",
                         is_malware_mutex ? "Mutex / IPC lock" : "Synchronization lock API",
                         sym->name);
                snprintf(det, sizeof det, "Lock/concurrency primitive %s (VA 0x%llx) referenced at 0x%llx.",
                         sym->name, (unsigned long long)sym->addr, (unsigned long long)site_va);
                if (swarm_add_finding(sc, site_va, 4, "lock", is_malware_mutex ? 2 : 1, 90, ttl, det, "hunter")) {
                    snprintf(cmt, sizeof cmt, "[Hunter] Lock primitive: %s", sym->name);
                    swarm_add_comment(sc, site_va, cmt, "hunter");
                    last_va = site_va;
                    sw->locks_done++;
                    found++;
                }
                break;
            }
        }
    }

    for (i = 0; i < sc->nstrings && found < 32; i++) {
        const BinString *bs = &sc->strings[i];
        const char *s = bs->text;
        uint64_t va = bs->va;
        if (!s || strlen(s) < 6) continue;
        if (strstr(s, "Global\\") || strstr(s, "Local\\") || strstr(s, "BaseNamedObjects\\") ||
            strstr(s, "\\\\.\\pipe\\") || ci_contains(s, ".lock") ||
            strstr(s, "/var/run/") || ci_contains(s, "mutex")) {
            if (!va) binary_off_to_va(&sc->bin, bs->off, &va);
            snprintf(ttl, sizeof ttl, "Named mutex / lock marker: \"%.44s\"", s);
            snprintf(det, sizeof det, "Lock/mutex identifier string at off 0x%zx (VA 0x%llx): \"%.140s\"",
                     bs->off, (unsigned long long)va, s);
            if (swarm_add_finding(sc, va, (uint64_t)bs->len, "lock", 2, 85, ttl, det, "hunter")) {
                snprintf(cmt, sizeof cmt, "[Hunter] Mutex/lock name: \"%.88s\"", s);
                swarm_add_comment(sc, va, cmt, "hunter");
                link_and_promote_xrefs(sc, va, (uint64_t)bs->len, "mutex/lock", "hunter");
                last_va = va ? va : last_va;
                sw->locks_done++;
                found++;
            }
        }
    }

    for (i = 0; i < sc->nidx && atomic_hits < 8; i++) {
        Insn ins;
        if (disasm_at(&sc->bin, sc->idx[i].off, sc->idx[i].va, &ins) < 1) continue;
        if (!strncmp(ins.text, "lock ", 5) || !strncmp(ins.text, "ldaxr", 5) ||
            !strncmp(ins.text, "stlxr", 5) || !strncmp(ins.text, "casal", 5) ||
            !strncmp(ins.text, "ldaddal", 7) || !strncmp(ins.text, "swpal", 5)) {
            snprintf(ttl, sizeof ttl, "Hardware atomic lock: %.48s", ins.text);
            snprintf(det, sizeof det, "Low-level spinlock / atomic synchronization '%s' at VA 0x%llx.",
                     ins.text, (unsigned long long)sc->idx[i].va);
            if (swarm_add_finding(sc, sc->idx[i].va, (uint64_t)ins.len, "lock", 1, 95, ttl, det, "hunter")) {
                snprintf(cmt, sizeof cmt, "[Hunter] Atomic lock: %s", ins.text);
                swarm_add_comment(sc, sc->idx[i].va, cmt, "hunter");
                last_va = sc->idx[i].va;
                sw->locks_done++;
                atomic_hits++;
            }
        }
    }

    if (found + atomic_hits > 0) {
        char m[160];
        snprintf(m, sizeof m, "Mapped %d lock/mutex/pipe primitive(s) and %d atomic site(s)", found, atomic_hits);
        collab_msg_send(&sc->collab, "hunter", "*", "finding", last_va, m);
    }
    snprintf(sw->activity, sizeof sw->activity, "Hunter carving embedded binaries, archives, scripts & configs...");
}

static void step_hunter_carve(ScalpelState *sc) {
    SwarmState *sw = &sc->swarm;
    const uint8_t *d = sc->bin.data;
    size_t n = sc->bin.len < (16u * 1024u * 1024u) ? sc->bin.len : (16u * 1024u * 1024u);
    size_t off;
    int found = 0;
    uint64_t last_va = sc->bin.entry;

    for (off = 0x40; off + 16 < n && found < 14; off++) {
        const char *kind = NULL;
        int sev = 2;
        if (d[off] == 0x7f && d[off + 1] == 'E' && d[off + 2] == 'L' && d[off + 3] == 'F' &&
            (d[off + 4] == 1 || d[off + 4] == 2) && (d[off + 5] == 1 || d[off + 5] == 2)) {
            kind = "Embedded ELF executable"; sev = 3;
        } else if (d[off] == 'M' && d[off + 1] == 'Z' && off + 0x40 < n) {
            uint32_t pe_off = (uint32_t)d[off + 0x3c] | ((uint32_t)d[off + 0x3d] << 8) |
                              ((uint32_t)d[off + 0x3e] << 16) | ((uint32_t)d[off + 0x3f] << 24);
            if (pe_off >= 0x40 && pe_off < 0x1000 && off + pe_off + 4 <= n &&
                d[off + pe_off] == 'P' && d[off + pe_off + 1] == 'E' &&
                d[off + pe_off + 2] == 0 && d[off + pe_off + 3] == 0) {
                kind = "Embedded PE/Windows executable"; sev = 3;
            }
        } else if (d[off] == 0xcf && d[off + 1] == 0xfa && d[off + 2] == 0xed && d[off + 3] == 0xfe &&
                   (d[off + 4] == 0x07 || d[off + 4] == 0x0c)) {
            kind = "Embedded Mach-O 64-bit binary"; sev = 3;
        } else if (d[off] == 'P' && d[off + 1] == 'K' && d[off + 2] == 0x03 && d[off + 3] == 0x04 &&
                   d[off + 4] <= 63 && d[off + 5] == 0) {
            kind = "Embedded ZIP/JAR/APK archive"; sev = 2;
        } else if (d[off] == 0x00 && d[off + 1] == 'a' && d[off + 2] == 's' && d[off + 3] == 'm' &&
                   d[off + 4] == 0x01 && d[off + 5] == 0x00 && d[off + 6] == 0x00 && d[off + 7] == 0x00) {
            kind = "Embedded WebAssembly module"; sev = 2;
        } else if (d[off] == 'S' && off + 16 <= n && memcmp(d + off, "SQLite format 3", 16) == 0) {
            kind = "Embedded SQLite 3 database"; sev = 2;
        } else if (d[off] == 0x1f && d[off + 1] == 0x8b && d[off + 2] == 0x08 && (d[off + 3] & 0xe0) == 0) {
            /* Filter spurious 3-byte hits by requiring a plausible OS byte (0..13 or 255) at +9 */
            if (off + 10 < n && (d[off + 9] <= 13 || d[off + 9] == 255)) {
                kind = "Embedded GZIP archive"; sev = 2;
            }
        } else if (d[off] == '%' && off + 8 < n && memcmp(d + off, "%PDF-1.", 7) == 0) {
            kind = "Embedded PDF document"; sev = 2;
        } else if (d[off] == 0x89 && off + 8 < n &&
                   memcmp(d + off, "\x89PNG\r\n\x1a\n", 8) == 0) {
            kind = "Embedded PNG image"; sev = 1;
        } else if (d[off] == 0x37 && off + 6 < n &&
                   memcmp(d + off, "\x37\x7a\xbc\xaf\x27\x1c", 6) == 0) {
            kind = "Embedded 7-Zip archive"; sev = 2;
        } else if (d[off] == 'R' && off + 7 < n &&
                   memcmp(d + off, "Rar!\x1a\x07", 6) == 0) {
            kind = "Embedded RAR archive"; sev = 2;
        } else if (d[off] == 'd' && off + 8 < n &&
                   memcmp(d + off, "dex\n03", 6) == 0) {
            kind = "Embedded Android DEX bytecode"; sev = 3;
        } else if (d[off] == 0x1b && off + 5 < n &&
                   memcmp(d + off, "\x1bLua", 4) == 0) {
            kind = "Embedded Lua bytecode"; sev = 2;
        } else if (d[off] == '{' && d[off + 1] == '"' && off + 24 < n) {
            /* Quick embedded JSON config check (only non-exec regions with config keys) */
            const BinSection *sec = binary_section_at_off(&sc->bin, off);
            if (!sec || !(sec->flags & BIN_SEC_EXEC)) {
                char jbuf[128];
                size_t jl = n - off < 120 ? n - off : 120, k;
                bool ok = true;
                for (k = 0; k < jl; k++) {
                    if (d[off + k] == '}') { jbuf[k++] = '}'; jl = k; break; }
                    if (d[off + k] < 32 || d[off + k] >= 127) { ok = false; break; }
                    jbuf[k] = (char)d[off + k];
                }
                if (ok && jl >= 16) {
                    jbuf[jl] = '\0';
                    if (ci_contains(jbuf, "\"url\"") || ci_contains(jbuf, "\"host\"") ||
                        ci_contains(jbuf, "\"token\"") || ci_contains(jbuf, "\"api_key\"") ||
                        ci_contains(jbuf, "\"c2\"") || ci_contains(jbuf, "\"endpoint\"")) {
                        kind = "Embedded JSON config object"; sev = 3;
                    }
                }
            }
        }
        if (kind) {
            uint64_t va = 0;
            char ttl[96], det[256], cmt[192];
            binary_off_to_va(&sc->bin, off, &va);
            snprintf(ttl, sizeof ttl, "%s @ off 0x%zx", kind, off);
            snprintf(det, sizeof det, "Carved %s magic header at file offset 0x%zx (VA 0x%llx).",
                     kind, off, (unsigned long long)va);
            if (swarm_add_finding(sc, va, 64, "malware", sev, 90, ttl, det, "hunter")) {
                snprintf(cmt, sizeof cmt, "[Hunter] %s", kind);
                swarm_add_comment(sc, va, cmt, "hunter");
                link_and_promote_xrefs(sc, va, 64, kind, "hunter");
                last_va = va ? va : last_va;
                sw->embedded_done++;
                found++;
            }
            off += 63;
        }
    }
    if (found > 0) {
        char m[160];
        snprintf(m, sizeof m, "Carved %d embedded binary/archive/config payload(s) inside image", found);
        collab_msg_send(&sc->collab, "hunter", "*", "finding", last_va, m);
    }
    collab_agent_heartbeat(&sc->collab, "hunter", AGENT_ACTIVE, last_va, 0);
    sw->phase = SWARM_DEOBF;
    sw->step_idx = 0;
    snprintf(sw->activity, sizeof sw->activity, "Deobf decoding strings, API hashes, CFF & escalating hidden IOCs...");
}

/* ---------------- Phase 3: Deobf + Hidden Secret/IOC Escalation ---------------- */
static void step_deobf(ScalpelState *sc) {
    SwarmState *sw = &sc->swarm;
    int i, added = 0, hidden_iocs = 0;
    uint64_t last_va = sc->bin.entry;
    char ttl[96], det[256], cmt[192], b64_dec[192];

    collab_agent_register(&sc->collab, "deobf", "Deobf", "deobf",
                          "xor,multi-xor,add,stack-str,cff,api-hash,antidebug", sc->bin.entry);
    collab_agent_heartbeat(&sc->collab, "deobf", AGENT_WORKING, sc->bin.entry, 0);

    if (!sc->deobf_ran && sc->bin.len <= 32u * 1024u * 1024u)
        scalpel_run_deobf(sc);

    for (i = 0; i < sc->deobf.nstrs && i < 32; i++) {
        const DecodedString *ds = &sc->deobf.strs[i];
        uint64_t va = ds->va;
        const char *tag = ds->kind == DEOBF_STR_STUB ? "XOR stub"
                        : ds->kind == DEOBF_STR_STACK ? "stack"
                        : ds->kind == DEOBF_STR_XOR_MULTI ? "multi-XOR"
                        : ds->kind == DEOBF_STR_ADD ? "ADD/SUB" : "XOR";
        const char *icat = NULL, *ikind = NULL;
        int isev = 0;
        bool ikey = false;
        bool is_hidden_ioc = scalpel_classify_secret_ioc(ds->text, &icat, &isev, &ikind, &ikey);
        int sev = is_hidden_ioc ? (isev >= 3 ? isev : 3) : 2;
        if (!va) binary_off_to_va(&sc->bin, ds->off, &va);

        if (is_hidden_ioc) {
            snprintf(ttl, sizeof ttl, "Hidden %s (%s): \"%.36s\"", ikind, tag, ds->text);
            snprintf(det, sizeof det, "Deobfuscated %s (key 0x%02x, len %d) @ off 0x%zx (VA 0x%llx) revealed %s: \"%.120s\"",
                     tag, ds->key, ds->len, ds->off, (unsigned long long)va, ikind, ds->text);
            if (swarm_add_finding(sc, va, (uint64_t)ds->len, icat, sev, 94, ttl, det, "deobf")) {
                sw->decoded_iocs_done++;
                if (ikey) sw->keys_done++;
                else sw->iocs_done++;
                hidden_iocs++;
                added++;
            }
        } else if (try_decode_b64_ioc(ds->text, b64_dec, sizeof b64_dec)) {
            scalpel_classify_secret_ioc(b64_dec, &icat, &isev, &ikind, &ikey);
            snprintf(ttl, sizeof ttl, "Double-encoded (%s+B64) %s: \"%.28s\"", tag, ikind ? ikind : "IOC", b64_dec);
            snprintf(det, sizeof det, "Deobf %s + Base64 @ off 0x%zx (VA 0x%llx) -> \"%.128s\"",
                     tag, ds->off, (unsigned long long)va, b64_dec);
            if (swarm_add_finding(sc, va, (uint64_t)ds->len, icat ? icat : "obfuscation", isev >= 3 ? isev : 3, 95, ttl, det, "deobf")) {
                sw->b64_decoded_done++;
                sw->decoded_iocs_done++;
                hidden_iocs++;
                added++;
            }
        } else {
            snprintf(ttl, sizeof ttl, "Decoded %s string: \"%.44s\"", tag, ds->text);
            snprintf(det, sizeof det, "Key 0x%02x, len %d at off 0x%zx (VA 0x%llx): \"%.160s\"",
                     ds->key, ds->len, ds->off, (unsigned long long)va, ds->text);
            if (swarm_add_finding(sc, va, (uint64_t)ds->len, "obfuscation", sev, 90, ttl, det, "deobf"))
                added++;
        }
        snprintf(cmt, sizeof cmt, "[Deobf] %s(0x%02x): \"%.96s\"", tag, ds->key, ds->text);
        swarm_add_comment(sc, va, cmt, "deobf");
        if (ds->kind == DEOBF_STR_STUB || is_hidden_ioc) {
            int fi = find_func_idx_containing(sc, va);
            if (fi >= 0) scalpel_swarm_promote_func(sc, fi);
            link_and_promote_xrefs(sc, va, (uint64_t)ds->len, tag, "deobf");
        }
        complete_tasks_near(sc, va, "deobf", "string decoded & annotated");
        last_va = va ? va : last_va;
    }

    for (i = 0; i < sc->deobf.nhashes && i < 24; i++) {
        const ApiHash *ah = &sc->deobf.hashes[i];
        uint64_t va = 0;
        int fi;
        if (!ah->resolved[0]) continue;
        binary_off_to_va(&sc->bin, ah->off, &va);
        fi = find_func_idx_containing(sc, va);
        if (fi >= 0) scalpel_swarm_promote_func(sc, fi);
        snprintf(ttl, sizeof ttl, "Resolved API hash -> %s", ah->resolved);
        snprintf(det, sizeof det, "Hash 0x%08x at off 0x%zx resolved to dynamic API %s.",
                 ah->hash, ah->off, ah->resolved);
        if (swarm_add_finding(sc, va, 4, "malware", 3, 95, ttl, det, "deobf")) added++;
        snprintf(cmt, sizeof cmt, "[Deobf] API hash 0x%08x -> %s", ah->hash, ah->resolved);
        swarm_add_comment(sc, va, cmt, "deobf");
        complete_tasks_near(sc, va, "deobf", ah->resolved);
        last_va = va ? va : last_va;
    }
    for (i = 0; i < sc->deobf.nflats && i < 12; i++) {
        const FlattenInfo *fl = &sc->deobf.flats[i];
        int fi = find_func_idx_containing(sc, fl->func_addr);
        if (fi >= 0) scalpel_swarm_promote_func(sc, fi);
        snprintf(ttl, sizeof ttl, "Control-flow flattening (%d blocks, %d dead)", fl->norder, fl->ndead);
        snprintf(det, sizeof det, "Function 0x%llx dispatcher 0x%llx: recovered %d ordered blocks, %d dead blocks.",
                 (unsigned long long)fl->func_addr, (unsigned long long)fl->dispatcher_va, fl->norder, fl->ndead);
        if (swarm_add_finding(sc, fl->func_addr, 0, "obfuscation", 3, 90, ttl, det, "deobf")) added++;
        snprintf(cmt, sizeof cmt, "[Deobf] Flattened CFG (dispatcher 0x%llx, %d recovered, %d dead)",
                 (unsigned long long)fl->dispatcher_va, fl->norder, fl->ndead);
        swarm_add_comment(sc, fl->func_addr, cmt, "deobf");
        complete_tasks_near(sc, fl->func_addr, "deobf", "CFG order recovered");
        last_va = fl->func_addr;
    }
    {
        int ad = 0;
        for (i = 0; i < sc->deobf.nannots && ad < 16; i++) {
            const DeobfAnnot *an = &sc->deobf.annots[i];
            int fi;
            if (an->kind != ANN_ANTIDEBUG) continue;
            fi = find_func_idx_containing(sc, an->va);
            if (fi >= 0) scalpel_swarm_promote_func(sc, fi);
            snprintf(ttl, sizeof ttl, "Anti-debug / VM trap: %.56s", an->note);
            snprintf(det, sizeof det, "Detected at VA 0x%llx (off 0x%zx): %s",
                     (unsigned long long)an->va, an->off, an->note);
            if (swarm_add_finding(sc, an->va, 4, "malware", 3, 90, ttl, det, "deobf")) { ad++; added++; }
            snprintf(cmt, sizeof cmt, "[Deobf] Anti-debug/VM: %.120s", an->note);
            swarm_add_comment(sc, an->va, cmt, "deobf");
            complete_tasks_near(sc, an->va, "deobf", "anti-debug annotated");
            last_va = an->va ? an->va : last_va;
        }
    }

    if (added > 0) {
        char m[192];
        snprintf(m, sizeof m, "Decoded %d obfuscation artifact(s) (%d hidden secret/IOC hit(s) escalated!)",
                 added, hidden_iocs);
        collab_msg_send(&sc->collab, "deobf", "*", "finding", last_va, m);
    }
    collab_agent_heartbeat(&sc->collab, "deobf", AGENT_ACTIVE, last_va, 0);
    sw->phase = SWARM_CORRELATOR;
    sw->step_idx = 0;
    snprintf(sw->activity, sizeof sw->activity, "Correlator mapping ALL vuln sinks, auth gates & call paths...");
}

/* ---------------- Phase 4: Correlator (Full-Binary Sink Sweep + Reachability Paths) ---------------- */
static void step_correlator(ScalpelState *sc) {
    SwarmState *sw = &sc->swarm;
    IntelCtx ic;
    int fi_i, sinks = 0, reachable = 0, auth_hits = 0;
    int limit = sc->nfuncs < 512 ? sc->nfuncs : 512;

    collab_agent_register(&sc->collab, "correlator", "Correlator", "correlator",
                          "call-paths,reachability,vuln-sinks,auth-gates", sc->bin.entry);
    collab_agent_heartbeat(&sc->collab, "correlator", AGENT_WORKING, sc->bin.entry, 0);
    scalpel_intel_ctx(sc, &ic);

    /* 1. Scan ALL functions for dangerous sinks & auth/license gate patterns */
    for (fi_i = 0; fi_i < limit; fi_i++) {
        const BinFunction *fn = &sc->funcs[fi_i];
        uint64_t fsize = fn->size ? fn->size : 0x400;
        XrefEdge edges[64];
        int ne, ei;
        bool has_cmp_auth = false, has_auth_str = false;

        if (sc->nxref_edges <= 0) break;
        ne = analysis_xrefs_from(sc->xref_edges, sc->nxref_edges, fn->addr, fsize, edges, 64);
        for (ei = 0; ei < ne && ei < 64; ei++) {
            if (edges[ei].kind == XREF_CALL) {
                char cn[96];
                uint64_t path[16];
                char pstr[160];
                int npath = 0;
                const char *skind = NULL;
                int ssev = 3;
                intel_resolve_name(&ic, edges[ei].to_va, cn, sizeof cn);

                if (ci_contains(cn, "strcpy") || ci_contains(cn, "strcat") ||
                    ci_contains(cn, "sprintf") || !strcmp(cn, "gets") || !strcmp(cn, "_gets")) {
                    skind = "Unsafe buffer sink";
                } else if (ci_contains(cn, "system") || ci_contains(cn, "popen") ||
                           ci_contains(cn, "execve") || ci_contains(cn, "WinExec") ||
                           ci_contains(cn, "ShellExecute")) {
                    skind = "Command execution sink";
                } else if (ci_contains(cn, "VirtualAlloc") || ci_contains(cn, "WriteProcessMemory") ||
                           ci_contains(cn, "CreateRemoteThread") || ci_contains(cn, "mprotect") ||
                           ci_contains(cn, "NtMapViewOfSection") || ci_contains(cn, "task_for_pid")) {
                    skind = "Injection/memory sink";
                } else if (ci_contains(cn, "strcmp") || ci_contains(cn, "strncmp") ||
                           ci_contains(cn, "memcmp")) {
                    has_cmp_auth = true;
                } else if ((!strcmp(cn, "printf") || !strcmp(cn, "_printf") ||
                            !strcmp(cn, "fprintf") || !strcmp(cn, "_fprintf") ||
                            !strcmp(cn, "syslog") || !strcmp(cn, "_syslog")) &&
                           sc->bin.arch != ARCH_UNKNOWN) {
                    /* Heuristic format-string audit: check whether the 24 bytes preceding the call
                       contain an immediate data/string load into the format-arg register. */
                    size_t coff = 0;
                    bool saw_const_fmt = false;
                    if (binary_va_to_off(&sc->bin, edges[ei].from_va, &coff)) {
                        size_t back_start = coff > 24 ? coff - 24 : 0;
                        int xi;
                        for (xi = 0; xi < ne; xi++) {
                            if (edges[xi].kind == XREF_DATA &&
                                edges[xi].from_off >= back_start && edges[xi].from_off < coff &&
                                intel_find_string_at(&ic, edges[xi].to_va) >= 0) {
                                saw_const_fmt = true;
                                break;
                            }
                        }
                        if (!saw_const_fmt) {
                            char ttl[96], det[256];
                            snprintf(ttl, sizeof ttl, "Potential format-string call (%s) in %s", cn, fn->name);
                            snprintf(det, sizeof det, "Call @ 0x%llx -> %s without nearby constant format-string literal xref; audit format arg provenance.",
                                     (unsigned long long)edges[ei].from_va, cn);
                            if (swarm_add_finding(sc, edges[ei].from_va, 4, "vuln", 2, 72, ttl, det, "correlator")) {
                                sw->fmt_vulns_done++;
                                sw->vulns_done++;
                                sinks++;
                                scalpel_swarm_promote_func(sc, fi_i);
                            }
                        }
                    }
                } else if (ci_contains(cn, "malloc") || ci_contains(cn, "realloc") ||
                           ci_contains(cn, "VirtualAlloc")) {
                    /* Heuristic integer-overflow alloc: imul/mul/shl/lsl within 24 bytes prior */
                    size_t coff = 0;
                    if (binary_va_to_off(&sc->bin, edges[ei].from_va, &coff)) {
                        size_t pos = coff > 20 ? coff - 20 : 0;
                        uint64_t pva = edges[ei].from_va - (coff - pos);
                        int guard = 0;
                        while (pos < coff && guard++ < 8) {
                            Insn pins;
                            int st = disasm_at(&sc->bin, pos, pva, &pins);
                            if (st < 1) st = 1;
                            if (!strcmp(pins.mnemonic, "imul") || !strcmp(pins.mnemonic, "mul") ||
                                !strcmp(pins.mnemonic, "shl") || !strcmp(pins.mnemonic, "lsl")) {
                                char ttl[96], det[256];
                                snprintf(ttl, sizeof ttl, "Computed alloc size (%s -> %s) in %s", pins.mnemonic, cn, fn->name);
                                snprintf(det, sizeof det, "Arithmetic '%s' @ 0x%llx feeds %s @ 0x%llx; check for integer overflow before allocation.",
                                         pins.text, (unsigned long long)pva, cn, (unsigned long long)edges[ei].from_va);
                                if (swarm_add_finding(sc, edges[ei].from_va, 4, "vuln", 2, 70, ttl, det, "correlator")) {
                                    sw->int_ovf_done++;
                                    sw->vulns_done++;
                                    sinks++;
                                    scalpel_swarm_promote_func(sc, fi_i);
                                }
                                break;
                            }
                            pos += (size_t)st;
                            pva += (uint64_t)st;
                        }
                    }
                }

                if (skind) {
                    char ttl[96], det[256];
                    if (sc->bin.entry)
                        npath = analysis_find_call_path(sc->xref_edges, sc->nxref_edges,
                                                        sc->funcs, sc->nfuncs,
                                                        sc->bin.entry, fn->addr, 8, path, 12);
                    pstr[0] = '\0';
                    if (npath > 0) {
                        analysis_format_call_path(sc->funcs, sc->nfuncs, path, npath, pstr, sizeof pstr);
                        reachable++;
                        sw->reachable_done++;
                    }
                    snprintf(ttl, sizeof ttl, "%s (%s) in %s%s", skind, cn, fn->name,
                             npath > 0 ? " [REACHABLE]" : "");
                    snprintf(det, sizeof det, "Call @ 0x%llx -> %s.%s%s",
                             (unsigned long long)edges[ei].from_va, cn,
                             npath > 0 ? " Entry path: " : " (unreachable from entry)",
                             npath > 0 ? pstr : "");
                    if (swarm_add_finding(sc, edges[ei].from_va, 4, "vuln", ssev,
                                          npath > 0 ? 92 : 80, ttl, det, "correlator")) {
                        sw->vulns_done++;
                        sinks++;
                        scalpel_swarm_promote_func(sc, fi_i);
                    }
                }
            } else if (edges[ei].kind == XREF_DATA) {
                int si = intel_find_string_at(&ic, edges[ei].to_va);
                if (si >= 0) {
                    const char *st = sc->strings[si].text;
                    if (ci_contains(st, "password") || ci_contains(st, "license") ||
                        ci_contains(st, "serial") || ci_contains(st, "invalid key") ||
                        ci_contains(st, "access granted") || ci_contains(st, "access denied") ||
                        ci_contains(st, "correct") || ci_contains(st, "wrong") ||
                        ci_contains(st, "auth"))
                        has_auth_str = true;
                }
            }
        }
        if (has_cmp_auth && has_auth_str && auth_hits < 6) {
            char ttl[96], det[256];
            snprintf(ttl, sizeof ttl, "Auth / license gate candidate in %s", fn->name);
            snprintf(det, sizeof det, "Function %s (0x%llx) combines string/memory comparison with auth/license strings - prime patching/keygen target.",
                     fn->name, (unsigned long long)fn->addr);
            if (swarm_add_finding(sc, fn->addr, fsize, "logic", 2, 85, ttl, det, "correlator")) {
                swarm_add_comment(sc, fn->addr, "[Correlator] Auth/license comparison gate candidate", "correlator");
                scalpel_swarm_promote_func(sc, fi_i);
                auth_hits++;
            }
        }
    }

    /* 2. Annotate reachability from entry for existing high-severity findings */
    if (sc->bin.entry && sc->nxref_edges > 0) {
        int i;
        for (i = 0; i < sc->collab.nfindings; i++) {
            CollabFinding *f = &sc->collab.findings[i];
            uint64_t path[12];
            int npath;
            if (f->severity < 3 || !f->va || !strcmp(f->author, "correlator")) continue;
            if (strstr(f->detail, "Entry path:")) continue;
            /* Check direct call path to finding VA (or to a function referencing it) */
            npath = analysis_find_call_path(sc->xref_edges, sc->nxref_edges, sc->funcs, sc->nfuncs,
                                            sc->bin.entry, f->va, 6, path, 10);
            if (npath <= 0) {
                XrefEdge xto[4];
                if (analysis_xrefs_to(sc->xref_edges, sc->nxref_edges, f->va, f->len ? f->len : 1, xto, 4) > 0)
                    npath = analysis_find_call_path(sc->xref_edges, sc->nxref_edges, sc->funcs, sc->nfuncs,
                                                    sc->bin.entry, xto[0].from_va, 6, path, 10);
            }
            if (npath > 0) {
                char pstr[128];
                analysis_format_call_path(sc->funcs, sc->nfuncs, path, npath, pstr, sizeof pstr);
                {
                    size_t dl = strlen(f->detail);
                    if (dl + 16 + strlen(pstr) < sizeof f->detail) {
                        snprintf(f->detail + dl, sizeof f->detail - dl, " | Entry path: %s", pstr);
                        sw->reachable_done++;
                        reachable++;
                    }
                }
            }
        }
    }

    if (sinks > 0 || reachable > 0 || auth_hits > 0) {
        char m[192];
        snprintf(m, sizeof m, "Mapped %d sink(s), %d auth gate(s), %d entry-reachable path(s)",
                 sinks, auth_hits, reachable);
        collab_msg_send(&sc->collab, "correlator", "*", "finding", sc->bin.entry, m);
    }
    collab_agent_heartbeat(&sc->collab, "correlator", AGENT_ACTIVE, sc->bin.entry, 0);
    sw->phase = (sw->ntarget_funcs > 0) ? SWARM_REVERSER : SWARM_EMULATOR;
    sw->step_idx = 0;
    snprintf(sw->activity, sizeof sw->activity,
             sw->ntarget_funcs > 0 ? "Reverser profiling, naming & annotating promoted functions..."
                                   : "Emulator running sandboxed dynamic analysis...");
}

/* ---------------- Phase 5: Reverser (Up to 24 Promoted Functions) ---------------- */
static const char *suggest_semantic_prefix(const ScalpelState *sc, const FuncIntel *fi) {
    if (fi->addr == sc->bin.entry) return "entry_main";
    if (fi->caps & CAP_ANTIDEBUG) return "antidebug_probe";
    if (fi->caps & CAP_FLATTENED) return "obf_dispatcher";
    if (fi->caps & CAP_INJECT) return "proc_injector";
    if (fi->caps & CAP_VULN_SINK) return "vuln_handler";
    if ((fi->caps & CAP_CRYPTO) && fi->nloops > 0) return "crypto_cipher";
    if (fi->caps & CAP_CRYPTO) return "crypto_helper";
    if (fi->caps & CAP_NETWORK) return "net_handler";
    if (fi->caps & CAP_EXEC) return "cmd_executor";
    if (fi->caps & CAP_PERSIST) return "persist_setup";
    if (fi->caps & CAP_SYNC) return "sync_guard";
    if (fi->caps & CAP_PROCESS) return "proc_controller";
    if (fi->caps & CAP_MEMORY) return "mem_allocator";
    if (fi->caps & CAP_FILEIO) return "file_io_handler";
    if (fi->n_deobf_strs > 0) return "string_decoder";
    if (fi->nloops > 0 && fi->complexity >= 4) return "core_loop";
    if (fi->nstrs >= 2) return "string_routine";
    return NULL;
}

static void step_reverser(ScalpelState *sc) {
    SwarmState *sw = &sc->swarm;
    IntelCtx ic;
    FuncIntel fi;
    const BinFunction *fn;
    int fn_idx, lock_id = 0;
    char err[96], caps[128], cmt[192], name_now[96];

    if (sw->step_idx >= sw->ntarget_funcs) {
        collab_agent_heartbeat(&sc->collab, "reverser", AGENT_ACTIVE, sc->bin.entry, 0);
        sw->phase = SWARM_EMULATOR;
        sw->step_idx = 0;
        snprintf(sw->activity, sizeof sw->activity, "Emulator executing promoted functions in isolated sandbox...");
        return;
    }

    fn_idx = sw->target_funcs[sw->step_idx++];
    if (fn_idx < 0 || fn_idx >= sc->nfuncs) return;
    fn = &sc->funcs[fn_idx];

    collab_agent_register(&sc->collab, "reverser", "Reverser", "reverser",
                          "decompile,naming,vulns,cfg", fn->addr);
    collab_agent_heartbeat(&sc->collab, "reverser", AGENT_WORKING, fn->addr, 0);
    collab_lock_acquire(&sc->collab, "reverser", fn->addr, fn->addr + (fn->size ? fn->size : 16),
                        "autonomous function analysis", 15, err, sizeof err, &lock_id);

    scalpel_intel_ctx(sc, &ic);
    if (intel_analyze_func(&ic, fn, &fi)) {
        const char *existing_rename = collab_get_rename(&sc->collab, fn->addr);
        intel_format_caps(fi.caps, caps, sizeof caps);
        snprintf(name_now, sizeof name_now, "%s", fn->name);

        if (!existing_rename && is_autogen_name(fn->name)) {
            const char *pfx = suggest_semantic_prefix(sc, &fi);
            if (pfx) {
                char newname[96];
                if (!strcmp(pfx, "entry_main")) snprintf(newname, sizeof newname, "entry_main");
                else snprintf(newname, sizeof newname, "%s_%llx", pfx, (unsigned long long)(fn->addr & 0xfffffu));
                if (scalpel_rename(sc, fn->addr, newname, "reverser")) {
                    snprintf(name_now, sizeof name_now, "%s", newname);
                    sw->renames_done++;
                }
            }
        }

        if (!collab_get_proto(&sc->collab, fn->addr)) {
            char proto[160];
            int k;
            snprintf(proto, sizeof proto, "int64_t %s(", name_now);
            if (fi.inferred_args <= 0) {
                snprintf(proto + strlen(proto), sizeof proto - strlen(proto), "void)");
            } else {
                for (k = 0; k < fi.inferred_args && k < 6; k++)
                    snprintf(proto + strlen(proto), sizeof proto - strlen(proto),
                             "%sint64_t a%d", k ? ", " : "", k + 1);
                snprintf(proto + strlen(proto), sizeof proto - strlen(proto), ")");
            }
            collab_set_proto(&sc->collab, fn->addr, proto, "reverser");
        }

        snprintf(cmt, sizeof cmt, "[Reverser] risk %d | cx %d, %d loop(s), stack %dB | %s",
                 fi.risk_score, fi.complexity, fi.nloops, fi.stack_frame, caps);
        swarm_add_comment(sc, fn->addr, cmt, "reverser");

        if (fi.risk_score >= 45 || (fi.nloops > 0 && fi.complexity >= 4)) {
            char ttl[96], det[256];
            snprintf(ttl, sizeof ttl, "High-interest function %s (risk %d, cx %d)",
                     name_now, fi.risk_score, fi.complexity);
            snprintf(det, sizeof det, "VA 0x%llx: %d blocks, %d loops, %d callers, %d callees, %d strings, caps [%s].",
                     (unsigned long long)fn->addr, fi.nblocks, fi.nloops, fi.ncallers,
                     fi.ncallees, fi.nstrs, caps);
            swarm_add_finding(sc, fn->addr, fn->size,
                              (fi.caps & CAP_CRYPTO) ? "crypto"
                              : (fi.caps & (CAP_ANTIDEBUG | CAP_OBFUSCATED | CAP_FLATTENED)) ? "obfuscation"
                              : "logic",
                              fi.risk_score >= 65 ? 3 : 2, 82, ttl, det, "reverser");
        }

        complete_tasks_near(sc, fn->addr, "reverser", "profiled & annotated");
        snprintf(sw->activity, sizeof sw->activity, "Reverser analyzed %s (risk %d, %d/%d funcs)",
                 name_now, fi.risk_score, sw->step_idx, sw->ntarget_funcs);
    }

    if (lock_id > 0) collab_lock_release(&sc->collab, "reverser", lock_id, 0);
    if (sw->step_idx >= sw->ntarget_funcs) {
        char m[160];
        snprintf(m, sizeof m, "Profiled %d functions (%d auto-named, %d comments)",
                 sw->ntarget_funcs, sw->renames_done, sw->comments_done);
        collab_msg_send(&sc->collab, "reverser", "*", "handoff", sc->bin.entry, m);
        collab_agent_heartbeat(&sc->collab, "reverser", AGENT_ACTIVE, sc->bin.entry, 0);
        sw->phase = SWARM_EMULATOR;
        sw->step_idx = 0;
        snprintf(sw->activity, sizeof sw->activity, "Emulator executing promoted functions in isolated sandbox...");
    }
}

/* ---------------- Phase 6: Emulator + Dynamic Secret/IOC Escalation ---------------- */
static bool emu_resolve_cb(void *ctx, uint64_t va, char *out, size_t cap) {
    ScalpelState *sc = (ScalpelState *)ctx;
    const char *rn = collab_get_rename(&sc->collab, va);
    if (rn && rn[0]) { snprintf(out, cap, "%s", rn); return true; }
    return false;
}

static void step_emulator(ScalpelState *sc) {
    SwarmState *sw = &sc->swarm;
    int max_emu = sw->ntarget_funcs < 6 ? sw->ntarget_funcs : 6;
    uint64_t target_va = 0;
    char target_name[96];
    EmuTrace tr;
    int i, dyn_hits = 0;

    if (max_emu == 0 && sc->bin.entry && sw->step_idx == 0) {
        target_va = sc->bin.entry;
        snprintf(target_name, sizeof target_name, "entry");
        sw->step_idx = 1;
        max_emu = 1;
    } else if (sw->step_idx < max_emu) {
        int fi = sw->target_funcs[sw->step_idx++];
        if (fi >= 0 && fi < sc->nfuncs) {
            target_va = sc->funcs[fi].addr;
            snprintf(target_name, sizeof target_name, "%s", sc->funcs[fi].name);
        }
    } else {
        collab_agent_heartbeat(&sc->collab, "dyn", AGENT_ACTIVE, sc->bin.entry, 0);
        sw->phase = SWARM_SYNTHESIZER;
        sw->step_idx = 0;
        snprintf(sw->activity, sizeof sw->activity, "Synthesizer correlating attack & behavior chains...");
        return;
    }

    if (!target_va) return;

    collab_agent_register(&sc->collab, "dyn", "Emulator", "dynamic",
                          "sandbox-emu,unpack-diff,trace,indirect-cfg,dyn-ioc", target_va);
    collab_agent_heartbeat(&sc->collab, "dyn", AGENT_WORKING, target_va, 0);
    snprintf(sw->activity, sizeof sw->activity, "Emulator dynamically tracing %s (0x%llx)...",
             target_name, (unsigned long long)target_va);

    if (emu_run(&sc->bin, target_va, 512, NULL, emu_resolve_cb, sc, &tr)) {
        char ttl[96], det[256], cmt[192];

        if (tr.self_modified || tr.npatches > 0) {
            snprintf(ttl, sizeof ttl, "Dynamic unpack / self-modify in %s (%d byte diff)", target_name, tr.npatches);
            snprintf(det, sizeof det, "Sandboxed run of %s (%d steps, %d unique PCs) modified %d image byte(s)%s.",
                     target_name, tr.steps_executed, tr.unique_pcs, tr.npatches,
                     tr.self_modified ? " including EXECUTABLE code" : "");
            if (swarm_add_finding(sc, target_va, 0, "dynamic", tr.self_modified ? 4 : 3, 95, ttl, det, "dyn")) {
                sw->dynamic_done++;
                dyn_hits++;
            }
        }

        for (i = 0; i < tr.nbufs && i < 8; i++) {
            const EmuDecodedBuf *b = &tr.bufs[i];
            const char *icat = NULL, *ikind = NULL;
            int isev = 0;
            bool ikey = false;
            bool is_ioc = b->is_string && scalpel_classify_secret_ioc(b->preview, &icat, &isev, &ikind, &ikey);

            if (is_ioc) {
                snprintf(ttl, sizeof ttl, "Runtime-decrypted %s in %s: \"%.28s\"", ikind, target_name, b->preview);
                snprintf(det, sizeof det, "Dynamic emulation of %s revealed %s (%dB @ 0x%llx): \"%.120s\"",
                         target_name, ikind, b->len, (unsigned long long)b->va, b->preview);
                if (swarm_add_finding(sc, b->in_code_or_data ? b->va : target_va, (uint64_t)b->len,
                                      icat, isev >= 3 ? isev : 3, 96, ttl, det, "dyn")) {
                    sw->dynamic_done++;
                    sw->decoded_iocs_done++;
                    if (ikey) sw->keys_done++;
                    else sw->iocs_done++;
                    dyn_hits++;
                }
            } else if (b->in_code_or_data) {
                snprintf(ttl, sizeof ttl, "Dynamic unpack/decrypt in %s: %.38s", target_name, b->preview);
                snprintf(det, sizeof det, "Emulation wrote %dB %s to image VA 0x%llx (%s).",
                         b->len, b->is_string ? "plaintext" : "bytes",
                         (unsigned long long)b->va, b->preview);
                if (swarm_add_finding(sc, b->va, (uint64_t)b->len, "dynamic", 3, 90, ttl, det, "dyn")) {
                    snprintf(cmt, sizeof cmt, "[Emulator] Decrypted @ runtime: %.96s", b->preview);
                    swarm_add_comment(sc, b->va, cmt, "dyn");
                    sw->dynamic_done++;
                    dyn_hits++;
                }
            } else if (b->is_string && strlen(b->preview) >= 5) {
                snprintf(ttl, sizeof ttl, "Dynamic stack/heap string in %s: \"%.36s\"", target_name, b->preview);
                snprintf(det, sizeof det, "Constructed at runtime in %s (%d steps): \"%.140s\"",
                         target_name, tr.steps_executed, b->preview);
                if (swarm_add_finding(sc, target_va, (uint64_t)b->len, "dynamic", 2, 85, ttl, det, "dyn")) {
                    sw->dynamic_done++;
                    dyn_hits++;
                }
            }
        }

        for (i = 0; i < tr.nindirects && i < 6; i++) {
            snprintf(ttl, sizeof ttl, "Dynamic indirect %s -> 0x%llx",
                     tr.indirects[i].is_call ? "call" : "jmp",
                     (unsigned long long)tr.indirects[i].to_va);
            snprintf(det, sizeof det, "Resolved dynamic control transfer from 0x%llx -> 0x%llx inside %s.",
                     (unsigned long long)tr.indirects[i].from_va,
                     (unsigned long long)tr.indirects[i].to_va, target_name);
            if (swarm_add_finding(sc, tr.indirects[i].from_va, 4, "dynamic", 2, 90, ttl, det, "dyn")) {
                int tgt_fi = find_func_idx_containing(sc, tr.indirects[i].to_va);
                snprintf(cmt, sizeof cmt, "[Emulator] Dynamic target -> 0x%llx",
                         (unsigned long long)tr.indirects[i].to_va);
                swarm_add_comment(sc, tr.indirects[i].from_va, cmt, "dyn");
                /* Auto-promote newly discovered indirect targets for Reverser/Emulator follow-up */
                if (tgt_fi >= 0) scalpel_swarm_promote_func(sc, tgt_fi);
                sw->dynamic_done++;
                dyn_hits++;
            }
        }

        /* Follow-up concrete-input probe on suspected auth/license-gate functions */
        if (count_findings_match(&sc->collab, "logic", "Auth / license gate") > 0) {
            EmuTrace tr2;
            uint64_t sva = 0;
            if (emu_run_ex(&sc->bin, target_va, 192, NULL,
                           (const uint8_t *)"admin", 5, &sva,
                           emu_resolve_cb, sc, &tr2) && tr2.unique_pcs > tr.unique_pcs) {
                snprintf(ttl, sizeof ttl, "Dynamic follow-up expanded coverage in %s (%d->%d PCs)",
                         target_name, tr.unique_pcs, tr2.unique_pcs);
                snprintf(det, sizeof det, "Concrete input 'admin' explored additional path(s) in %s (ret=0x%llx, %d calls).",
                         target_name, (unsigned long long)tr2.ret_val, tr2.ncalls);
                if (swarm_add_finding(sc, target_va, 0, "dynamic", 2, 85, ttl, det, "dyn")) {
                    sw->dynamic_done++;
                    dyn_hits++;
                }
            }
        }

        if (tr.hit_antidebug) {
            snprintf(ttl, sizeof ttl, "Dynamic: anti-debug executed in %s (bypassed)", target_name);
            snprintf(det, sizeof det, "Sandbox intercepted anti-debug instruction/API in %s (%d steps) and returned clean state.",
                     target_name, tr.steps_executed);
            if (swarm_add_finding(sc, target_va, 0, "dynamic", 3, 95, ttl, det, "dyn")) {
                sw->dynamic_done++;
                dyn_hits++;
            }
        } else if (tr.hit_syscall) {
            const char *sname = "direct syscall";
            for (i = 0; i < tr.ncalls; i++) {
                if (tr.calls[i].is_syscall) { sname = tr.calls[i].target_name; break; }
            }
            snprintf(ttl, sizeof ttl, "Dynamic: %s in %s", sname, target_name);
            snprintf(det, sizeof det, "Sandboxed run of %s executed %s (%d steps, %d calls, %d unique PCs).",
                     target_name, sname, tr.steps_executed, tr.ncalls, tr.unique_pcs);
            if (swarm_add_finding(sc, target_va, 0, "dynamic", 2, 90, ttl, det, "dyn")) {
                sw->dynamic_done++;
                dyn_hits++;
            }
        }

        if (dyn_hits > 0 || tr.ncalls > 0) {
            char m[192];
            snprintf(m, sizeof m, "Emulated %s (%d insns, %d PCs, %d calls, %d buf(s), %d diffB, %s)",
                     target_name, tr.steps_executed, tr.unique_pcs, tr.ncalls,
                     tr.nbufs, tr.npatches, tr.stop_reason);
            collab_msg_send(&sc->collab, "dyn", "*", "finding", target_va, m);
        }
    }

    if (sw->step_idx >= max_emu) {
        collab_agent_heartbeat(&sc->collab, "dyn", AGENT_ACTIVE, sc->bin.entry, 0);
        sw->phase = SWARM_SYNTHESIZER;
        sw->step_idx = 0;
        snprintf(sw->activity, sizeof sw->activity, "Synthesizer correlating attack & behavior chains...");
    }
}

/* ---------------- Phase 7: Synthesizer (Composite Attack / Behavior Chains) ---------------- */
static void add_chain(ScalpelState *sc, const char *name, int sev, int conf,
                      uint64_t anchor_va, const char *evidence) {
    SwarmState *sw = &sc->swarm;
    char ttl[96];
    if (sw->nchains < SWARM_MAX_CHAINS) {
        SwarmChain *ch = &sw->chains[sw->nchains++];
        snprintf(ch->name, sizeof ch->name, "%s", name);
        ch->severity = sev;
        ch->confidence = conf;
        ch->anchor_va = anchor_va;
        snprintf(ch->evidence, sizeof ch->evidence, "%s", evidence);
        sw->chains_done++;
    }
    snprintf(ttl, sizeof ttl, "Attack chain: %s", name);
    swarm_add_finding(sc, anchor_va, 0, "chain", sev, conf, ttl, evidence, "synth");
}

static void step_synthesizer(ScalpelState *sc) {
    SwarmState *sw = &sc->swarm;
    CollabHub *h = &sc->collab;
    int n_crypto = count_findings_match(h, "crypto", NULL);
    int n_net    = count_findings_match(h, "malware", "URL") + count_findings_match(h, "malware", "IPv4") +
                   count_findings_match(h, "malware", "webhook");
    int n_secret = count_findings_match(h, "vuln", "API key") + count_findings_match(h, "vuln", "Credential") +
                   count_findings_match(h, "crypto", "Private cryptographic");
    int n_pack   = count_findings_match(h, "obfuscation", "Packer") +
                   count_findings_match(h, "obfuscation", "High-entropy") +
                   count_findings_match(h, "obfuscation", "Entry-point anomaly") +
                   count_findings_match(h, "vuln", "RWX") +
                   count_findings_match(h, "dynamic", "unpack");
    int n_adbg   = count_findings_match(h, "malware", "Anti-debug") +
                   count_findings_match(h, "dynamic", "anti-debug");
    int n_hash   = count_findings_match(h, "malware", "Resolved API hash");
    int n_inject = count_findings_match(h, "vuln", "Injection/memory");
    int n_pers   = count_findings_match(h, "malware", "persistence") + count_findings_match(h, "malware", "Shell");
    int n_cmd    = count_findings_match(h, "vuln", "Command execution");
    int n_buf    = count_findings_match(h, "vuln", "Unsafe buffer");
    int n_auth   = count_findings_match(h, "logic", "Auth / license gate");
    char ev[224];

    collab_agent_register(h, "synth", "Synthesizer", "synthesizer",
                          "attack-chains,correlation,risk-scoring", sc->bin.entry);
    collab_agent_heartbeat(h, "synth", AGENT_WORKING, sc->bin.entry, 0);
    sw->nchains = 0;

    if (n_crypto > 0 && n_net > 0) {
        snprintf(ev, sizeof ev, "%d crypto indicator(s) + %d network/C2 endpoint(s)%s.",
                 n_crypto, n_net, sw->decoded_iocs_done > 0 ? " (includes deobf/decoded secret!)" : "");
        add_chain(sc, "Encrypted C2 / Exfiltration", 4, 92,
                  first_finding_va(h, "malware", "URL") ? first_finding_va(h, "malware", "URL") : sc->bin.entry, ev);
    }
    if (n_pack > 0 && (n_adbg > 0 || n_hash > 0)) {
        snprintf(ev, sizeof ev, "Packing/RWX/self-modify (%d) combined with anti-debug (%d) and API hashing (%d).",
                 n_pack, n_adbg, n_hash);
        add_chain(sc, "Evasive Packer / Reflective Loader", 4, 94, sc->bin.entry, ev);
    }
    if (n_inject > 0 && (n_hash > 0 || n_pack > 0 || n_adbg > 0)) {
        snprintf(ev, sizeof ev, "Process/memory injection primitives (%d) paired with stealth/obfuscation signals.", n_inject);
        add_chain(sc, "Process Injection / Hollowing", 4, 90,
                  first_finding_va(h, "vuln", "Injection/memory") ? first_finding_va(h, "vuln", "Injection/memory") : sc->bin.entry, ev);
    }
    if (n_secret > 0) {
        snprintf(ev, sizeof ev, "%d high-value credential/private-key/token artifact(s) recovered%s.",
                 n_secret, sw->b64_decoded_done > 0 ? " (some Base64-obfuscated)" : "");
        add_chain(sc, "Hardcoded / Hidden Secret Exposure", 4, 93,
                  first_finding_va(h, "vuln", "API key") ? first_finding_va(h, "vuln", "API key") : sc->bin.entry, ev);
    }
    if (sw->locks_done > 0 && (n_pers > 0 || n_net > 0)) {
        snprintf(ev, sizeof ev, "Mutex/lock guard (%d) + persistence/C2 (%d/%d) mirrors single-instance implant behavior.",
                 sw->locks_done, n_pers, n_net);
        add_chain(sc, "Persistent Single-Instance Implant", 3, 86,
                  first_finding_va(h, "lock", NULL) ? first_finding_va(h, "lock", NULL) : sc->bin.entry, ev);
    }
    if ((n_cmd > 0 || n_buf > 0) && sw->reachable_done > 0) {
        snprintf(ev, sizeof ev, "%d buffer sink(s), %d command sink(s); %d reachable call-path(s) proven from entry.",
                 n_buf, n_cmd, sw->reachable_done);
        add_chain(sc, "Reachable Exploitation / RCE Surface", 4, 91,
                  first_finding_va(h, "vuln", "REACHABLE") ? first_finding_va(h, "vuln", "REACHABLE") : sc->bin.entry, ev);
    }
    if (sw->embedded_done > 0) {
        snprintf(ev, sizeof ev, "%d embedded executable/archive/config payload(s) carved from image.", sw->embedded_done);
        add_chain(sc, "Embedded Multi-Stage Dropper", 3, 89,
                  first_finding_va(h, "malware", "Embedded") ? first_finding_va(h, "malware", "Embedded") : sc->bin.entry, ev);
    }
    if (n_auth > 0) {
        snprintf(ev, sizeof ev, "%d auth/license comparison gate(s) with credential/status strings identified.", n_auth);
        add_chain(sc, "Auth / License Gate Candidate", 2, 85,
                  first_finding_va(h, "logic", "Auth / license gate") ? first_finding_va(h, "logic", "Auth / license gate") : sc->bin.entry, ev);
    }

    if (sw->nchains > 0) {
        char m[192];
        snprintf(m, sizeof m, "Synthesized %d composite attack/behavior chain(s) across swarm evidence", sw->nchains);
        collab_msg_send(h, "synth", "*", "alert", sc->bin.entry, m);
    }
    collab_agent_heartbeat(h, "synth", AGENT_ACTIVE, sc->bin.entry, 0);
    sw->phase = SWARM_AUDITOR;
    sw->step_idx = 0;
    snprintf(sw->activity, sizeof sw->activity, "Auditor running evidence-based verification & Chronicle commit...");
}

/* ---------------- Phase 8: Auditor (Evidence-Based Peer Review + Chronicle + Tag) ---------------- */
static void step_auditor(ScalpelState *sc) {
    SwarmState *sw = &sc->swarm;
    CollabHub *h = &sc->collab;
    int i, verified = 0, hi_sev = 0, unref = 0, risk = 0;
    char cmsg[192], msg[240];

    collab_agent_register(h, "auditor", "Auditor", "verifier",
                          "evidence-audit,peer-review,chronicle,milestone", sc->bin.entry);
    collab_agent_heartbeat(h, "auditor", AGENT_WORKING, sc->bin.entry, 0);

    for (i = 0; i < h->nfindings; i++) {
        CollabFinding *f = &h->findings[i];
        if (f->severity >= 3) hi_sev++;
        risk += (f->severity == 4) ? 14 : (f->severity == 3) ? 8 : (f->severity == 2) ? 3 : 1;
        if (f->status == FINDING_HYPOTHESIS && strcmp(f->author, "auditor") != 0) {
            size_t off = 0;
            bool mapped = (f->va == 0) || binary_va_to_off(&sc->bin, f->va, &off);
            bool has_xref = (f->va == 0) || (sc->nxref_edges > 0 &&
                            analysis_xrefs_to(sc->xref_edges, sc->nxref_edges, f->va,
                                              f->len ? f->len : 1, NULL, 0) > 0);
            bool is_corroborated = !strcmp(f->category, "chain") ||
                                   !strcmp(f->category, "dynamic") ||
                                   !strcmp(f->author, "correlator") ||
                                   !strcmp(f->author, "deobf") ||
                                   (f->confidence >= 88) ||
                                   (mapped && has_xref && f->confidence >= 78);
            if (mapped && is_corroborated) {
                int new_conf = f->confidence + (has_xref ? 6 : 3);
                if (new_conf > 98) new_conf = 98;
                collab_finding_review(h, f->id, "auditor", FINDING_VERIFIED, new_conf,
                                      has_xref ? "mapped + xref-corroborated" : "evidence corroborated across passes",
                                      NULL, 0);
                verified++;
            } else {
                unref++;
            }
        }
    }
    if (risk > 100) risk = 100;
    sw->verified_done = verified;
    sw->overall_risk = risk;

    /* Close umbrella peer-review task cleanly */
    complete_tasks_near(sc, 0, "auditor", "swarm evidence audit committed to Chronicle");

    snprintf(cmsg, sizeof cmsg,
             "swarm: %d discoveries (%d verified, %d chains), %d crypto/keys, %d locks, %d dyn, %d decoded-IOC",
             h->nfindings, verified, sw->chains_done,
             sw->crypto_done + sw->keys_done, sw->locks_done,
             sw->dynamic_done, sw->decoded_iocs_done);
    scalpel_chronicle_commit(sc, "auditor", "verifier", cmsg, NULL);
    {
        char terr[96];
        chron_create_tag(&h->chron, "swarm-audit", "HEAD", "auditor",
                         "autonomous 8-phase RE audit checkpoint", terr, sizeof terr);
    }

    if (sw->chains_done > 0 || hi_sev > 0)
        snprintf(sw->summary, sizeof sw->summary,
                 "%d discoveries (%d verified, %d chains, %d hi/crit) - risk %d/100",
                 h->nfindings, verified, sw->chains_done, hi_sev, risk);
    else
        snprintf(sw->summary, sizeof sw->summary,
                 "%d discoveries (%d verified) - %d named - %d crypto/keys - %d locks - L%llu",
                 h->nfindings, verified, sw->renames_done,
                 sw->crypto_done + sw->keys_done, sw->locks_done,
                 (unsigned long long)h->chron.lamport);

    snprintf(msg, sizeof msg,
             "Audit done: %d verified, %d kept as hypothesis, %d chain(s), risk %d/100, Chronicle %.10s",
             verified, unref, sw->chains_done, risk, h->chron.head_commit);
    collab_msg_send(h, "auditor", "*", "chronicle", sc->bin.entry, msg);
    collab_agent_heartbeat(h, "auditor", AGENT_ACTIVE, sc->bin.entry, 0);

    sw->phase = SWARM_DONE;
    sw->done_steps = sw->total_steps;
    snprintf(sw->activity, sizeof sw->activity, "%s", sw->summary);
    scalpel_set_status(sc, "Swarm complete: %s", sw->summary);
}

/* ---------------- Public API ---------------- */
void scalpel_swarm_start(ScalpelState *sc) {
    SwarmState *sw;
    if (!sc) return;
    sw = &sc->swarm;
    memset(sw, 0, sizeof *sw);
    sw->auto_run = true;
    sw->paused = false;
    sw->last_tick = -10.0;
    if (!sc->loaded || !sc->bin.data) {
        sw->phase = SWARM_IDLE;
        return;
    }
    sw->phase = SWARM_SCOUT;
    sw->total_steps = 12;
    snprintf(sw->activity, sizeof sw->activity, "Scout triaging posture, mitigations & runtime...");
}

void scalpel_swarm_restart(ScalpelState *sc) {
    if (!sc || !sc->loaded || !sc->bin.data) return;
    scalpel_swarm_start(sc);
}

bool scalpel_swarm_tick(ScalpelState *sc, double now_sec) {
    SwarmState *sw;
    if (!sc || !sc->loaded || !sc->bin.data) return false;
    sw = &sc->swarm;
    if (!sw->auto_run || sw->paused || sw->phase == SWARM_IDLE || sw->phase == SWARM_DONE)
        return false;
    if (now_sec >= 0.0 && sw->last_tick >= 0.0 && (now_sec - sw->last_tick) < 0.10)
        return false;
    if (now_sec >= 0.0) sw->last_tick = now_sec;

    switch (sw->phase) {
    case SWARM_SCOUT:
        step_scout(sc);
        sw->done_steps++;
        return true;
    case SWARM_HUNTER:
        if (sw->step_idx == 0) { step_hunter_keys_and_iocs(sc); sw->step_idx = 1; }
        else if (sw->step_idx == 1) { step_hunter_crypto(sc); sw->step_idx = 2; }
        else if (sw->step_idx == 2) { step_hunter_locks(sc); sw->step_idx = 3; }
        else { step_hunter_carve(sc); }
        sw->done_steps++;
        return true;
    case SWARM_DEOBF:
        step_deobf(sc);
        sw->done_steps++;
        return true;
    case SWARM_CORRELATOR:
        step_correlator(sc);
        sw->done_steps++;
        return true;
    case SWARM_REVERSER:
        step_reverser(sc);
        sw->done_steps++;
        return true;
    case SWARM_EMULATOR:
        step_emulator(sc);
        sw->done_steps++;
        return true;
    case SWARM_SYNTHESIZER:
        step_synthesizer(sc);
        sw->done_steps++;
        return true;
    case SWARM_AUDITOR:
        step_auditor(sc);
        return true;
    default:
        return false;
    }
}

int scalpel_swarm_run_all(ScalpelState *sc) {
    int n = 0;
    if (!sc) return 0;
    while (n < 120 && scalpel_swarm_tick(sc, -1.0)) n++;
    return n;
}

float scalpel_swarm_progress(const SwarmState *sw) {
    if (!sw) return 0.0f;
    if (sw->phase == SWARM_DONE) return 1.0f;
    if (sw->phase == SWARM_IDLE || sw->total_steps <= 0) return 0.0f;
    if (sw->done_steps >= sw->total_steps) return 0.98f;
    return (float)sw->done_steps / (float)sw->total_steps;
}

const char *scalpel_swarm_phase_name(int phase) {
    switch (phase) {
    case SWARM_SCOUT:       return "Scout";
    case SWARM_HUNTER:      return "Hunter";
    case SWARM_DEOBF:       return "Deobf";
    case SWARM_CORRELATOR:  return "Correlator";
    case SWARM_REVERSER:    return "Reverser";
    case SWARM_EMULATOR:    return "Emulator";
    case SWARM_SYNTHESIZER: return "Synthesizer";
    case SWARM_AUDITOR:     return "Auditor";
    case SWARM_DONE:        return "Complete";
    default:                return "Idle";
    }
}
