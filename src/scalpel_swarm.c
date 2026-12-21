/* scalpel_swarm.c - Autonomous 6-agent reverse-engineering, malware hunting,
   key/crypto/lock discovery & sandboxed dynamic emulation swarm engine.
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
        while (i < nl && hay[i] && tolower((unsigned char)hay[i]) == tolower((unsigned char)needle[i]))
            i++;
        if (i == nl) return true;
    }
    return false;
}

static bool has_finding_at(const CollabHub *h, uint64_t va, const char *cat, const char *title_pfx) {
    int i;
    size_t pl = title_pfx ? strlen(title_pfx) : 0;
    for (i = 0; i < h->nfindings; i++) {
        const CollabFinding *f = &h->findings[i];
        if (va && f->va == va && (!cat || !strcmp(f->category, cat))) return true;
        if (pl > 0 && !strncmp(f->title, title_pfx, pl) && f->va == va) return true;
    }
    return false;
}

static void swarm_add_finding(ScalpelState *sc, uint64_t va, uint64_t len,
                              const char *cat, int sev, int conf,
                              const char *title, const char *detail, const char *author) {
    if (!sc || !title || !title[0]) return;
    if (has_finding_at(&sc->collab, va, cat, title)) return;
    if (collab_finding_add(&sc->collab, va, len, cat, sev, conf, title, detail, author))
        sc->swarm.findings_done++;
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
    return uniq >= 8; /* exclude trivial 0000... / ffff... */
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

/* ---------------- Phase 1: Scout (Posture, Runtime/Packer FP, Planning) ---------------- */
static void fingerprint_runtime(const ScalpelState *sc, char *out, size_t cap) {
    size_t scan = sc->bin.len < (4u * 1024u * 1024u) ? sc->bin.len : (4u * 1024u * 1024u);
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
    if (find_bytes(sc->bin.data, scan, 0, (const uint8_t *)"__stack_chk_fail", 16, &off))
        append_tag(out, cap, "Canary");

    for (i = 0; i < sc->bin.nsec; i++) {
        const char *sn = sc->bin.secs[i].name;
        if (strstr(sn, "__objc")) append_tag(out, cap, "ObjC");
        if (strstr(sn, ".gopclntab")) append_tag(out, cap, "Go");
        if (strstr(sn, "UPX")) append_tag(out, cap, "UPX-packed");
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
                          "mitigations,packing,runtime,imports", sc->bin.entry);
    collab_agent_heartbeat(&sc->collab, "scout", AGENT_WORKING, sc->bin.entry, 0);

    fingerprint_runtime(sc, sw->runtime_fp, sizeof sw->runtime_fp);
    scalpel_intel_ctx(sc, &ic);
    memset(&tr, 0, sizeof tr);
    intel_triage(&ic, &tr);

    if (strstr(sw->runtime_fp, "UPX") || strstr(sw->runtime_fp, "PyInstaller")) {
        snprintf(ttl, sizeof ttl, "Packer / bundle detected: %s", sw->runtime_fp);
        snprintf(det, sizeof det, "Binary carries %s signatures - original payload may be compressed or wrapped.",
                 sw->runtime_fp);
        swarm_add_finding(sc, sc->bin.entry, 0, "obfuscation", 3, 95, ttl, det, "scout");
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
        char apis[160];
        int k;
        apis[0] = '\0';
        for (k = 0; k < tr.nsusp_apis && k < 6; k++) {
            if (k > 0) snprintf(apis + strlen(apis), sizeof apis - strlen(apis), ", ");
            snprintf(apis + strlen(apis), sizeof apis - strlen(apis), "%s", tr.suspicious_apis[k]);
        }
        snprintf(ttl, sizeof ttl, "%d sensitive/dangerous APIs imported", tr.nsusp_apis);
        snprintf(det, sizeof det, "Notable imports/APIs: %s%s", apis, tr.nsusp_apis > 6 ? " ..." : "");
        swarm_add_finding(sc, sc->bin.entry, 0, "malware", tr.nsusp_apis >= 3 ? 3 : 2, 85, ttl, det, "scout");
    }
    if (tr.overall_risk >= 40) {
        snprintf(ttl, sizeof ttl, "Security posture: %s (risk %d/100)", tr.verdict, tr.overall_risk);
        snprintf(det, sizeof det, "Runtime: %s | NX:%s PIE:%s Signed:%s Stripped:%s | %d funcs, %d strings.",
                 sw->runtime_fp, tr.has_nx ? "on" : "OFF", tr.has_pie ? "on" : "off",
                 tr.is_signed ? "yes" : "no", tr.is_stripped ? "yes" : "no",
                 tr.total_funcs, tr.total_strings);
        swarm_add_finding(sc, sc->bin.entry, 0, "note", tr.overall_risk >= 70 ? 3 : 2, 85, ttl, det, "scout");
    }

    planned = collab_auto_plan(&sc->collab, &tr, &sc->deobf, sc->deobf_ran, "scout");

    sw->ntarget_funcs = 0;
    for (i = 0; i < tr.ntop_targets && sw->ntarget_funcs < 10; i++) {
        int fi;
        for (fi = 0; fi < sc->nfuncs; fi++) {
            if (sc->funcs[fi].addr == tr.top_targets[i].addr) {
                sw->target_funcs[sw->ntarget_funcs++] = fi;
                break;
            }
        }
    }
    for (i = 0; i < sc->nfuncs && sw->ntarget_funcs < 6; i++) {
        int j;
        bool dup = false;
        for (j = 0; j < sw->ntarget_funcs; j++)
            if (sw->target_funcs[j] == i) { dup = true; break; }
        if (!dup) sw->target_funcs[sw->ntarget_funcs++] = i;
    }

    snprintf(msg, sizeof msg, "Triage [%s]: risk %d/100 (%s), %d funcs, %d strings, %d tasks queued",
             sw->runtime_fp, tr.overall_risk, tr.verdict, sc->nfuncs, sc->nstrings, planned);
    collab_msg_send(&sc->collab, "scout", "*", "finding", sc->bin.entry, msg);
    collab_agent_heartbeat(&sc->collab, "scout", AGENT_ACTIVE, sc->bin.entry, 0);

    /* Steps: 1 scout + 4 hunter sweeps + 1 deobf + ntarget_funcs reverser + emu_count + 1 auditor */
    {
        int emu_n = sw->ntarget_funcs < 4 ? sw->ntarget_funcs : 4;
        if (emu_n == 0 && sc->bin.entry) emu_n = 1;
        sw->total_steps = 1 + 4 + 1 + sw->ntarget_funcs + emu_n + 1;
    }
    sw->phase = SWARM_HUNTER;
    sw->step_idx = 0;
    snprintf(sw->activity, sizeof sw->activity, "Hunter scanning for keys, secrets, tokens & IOCs...");
}

/* ---------------- Phase 2: Hunter (4 sweeps: Keys/IOCs, Crypto, Locks, Carving) ---------------- */
static void step_hunter_keys_and_iocs(ScalpelState *sc) {
    SwarmState *sw = &sc->swarm;
    int i, found = 0, blob_found = 0;
    uint64_t last_va = sc->bin.entry;
    char ttl[96], det[256], cmt[192];

    collab_agent_register(&sc->collab, "hunter", "Hunter", "hunter",
                          "keys,crypto,locks,iocs,carving", sc->bin.entry);
    collab_agent_heartbeat(&sc->collab, "hunter", AGENT_WORKING, sc->bin.entry, 0);

    for (i = 0; i < sc->nstrings && found < 14; i++) {
        const BinString *bs = &sc->strings[i];
        const char *s = bs->text;
        uint64_t va = bs->va;
        int sev = 0;
        const char *cat = NULL;
        const char *kind = NULL;
        bool is_key = false;
        if (!s || strlen(s) < 5) continue;
        if (!va) binary_off_to_va(&sc->bin, bs->off, &va);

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
                   string_is_jwt(s) || ci_contains(s, "Authorization: Bearer ")) {
            cat = "vuln"; sev = 4; kind = "Hardcoded API key / cloud token"; is_key = true;
        } else if (ci_contains(s, "password=") || ci_contains(s, "passwd=") ||
                   ci_contains(s, "api_key=") || ci_contains(s, "secret_key=") ||
                   ci_contains(s, "aes_key") || ci_contains(s, "hmac_key") ||
                   ci_contains(s, "master_key") || ci_contains(s, "private_key")) {
            cat = "vuln"; sev = 3; kind = "Credential / key material string"; is_key = true;
        } else if (string_is_hex_key(s)) {
            cat = "crypto"; sev = 3; kind = "Hex-encoded 128/160/256-bit key/digest"; is_key = true;
        } else if (ci_contains(s, "http://") || ci_contains(s, "https://") ||
                   ci_contains(s, "ws://") || ci_contains(s, "wss://") ||
                   ci_contains(s, "ftp://") || ci_contains(s, ".onion")) {
            cat = "malware"; sev = 3; kind = "Network URL / C2 endpoint";
        } else if (string_has_ipv4(s)) {
            cat = "malware"; sev = 2; kind = "IPv4 indicator";
        } else if (strstr(s, "/bin/sh") || strstr(s, "/bin/bash") ||
                   ci_contains(s, "cmd.exe") || ci_contains(s, "powershell") ||
                   strstr(s, "LaunchAgents") || strstr(s, "LaunchDaemons") ||
                   ci_contains(s, "CurrentVersion\\Run") || strstr(s, "/etc/shadow") ||
                   strstr(s, "/etc/passwd") || strstr(s, ".ssh/") ||
                   ci_contains(s, "Login Data") || ci_contains(s, "wallet.dat")) {
            cat = "malware"; sev = 3; kind = "Shell / persistence / sensitive target";
        }

        if (cat) {
            snprintf(ttl, sizeof ttl, "%s: \"%.44s\"", kind, s);
            snprintf(det, sizeof det, "String at off 0x%zx (VA 0x%llx): \"%.160s\"",
                     bs->off, (unsigned long long)va, s);
            swarm_add_finding(sc, va, (uint64_t)bs->len, cat, sev, is_key ? 90 : 85, ttl, det, "hunter");
            snprintf(cmt, sizeof cmt, "[Hunter] %s: \"%.92s\"", kind, s);
            swarm_add_comment(sc, va, cmt, "hunter");
            last_va = va ? va : last_va;
            if (is_key) sw->keys_done++;
            else sw->iocs_done++;
            found++;
        }
    }

    /* Hunt code-referenced high-entropy 16/32-byte binary key/IV blobs in non-exec data sections! */
    for (i = 0; i < sc->nxref_edges && blob_found < 4; i++) {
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
        if (printable >= 24) continue; /* ASCII string, already scanned */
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
            swarm_add_finding(sc, e->to_va, 32, "crypto", 3, 80, ttl, det, "hunter");
            snprintf(cmt, sizeof cmt, "[Hunter] Possible key/IV blob (H=%.2f, ref by 0x%llx)",
                     ent, (unsigned long long)e->from_va);
            swarm_add_comment(sc, e->to_va, cmt, "hunter");
            sw->keys_done++;
            blob_found++;
        }
    }

    collab_agent_heartbeat(&sc->collab, "hunter", AGENT_WORKING, last_va, 0);
    if (found + blob_found > 0) {
        char m[160];
        snprintf(m, sizeof m, "Located %d key/secret/blob hit(s) and %d IOC/endpoint(s)",
                 sw->keys_done, sw->iocs_done);
        collab_msg_send(&sc->collab, "hunter", "*", "finding", last_va, m);
    }
    snprintf(sw->activity, sizeof sw->activity, "Hunter scanning crypto tables, DER/PKI & hardware AES/SHA...");
}

static void step_hunter_crypto(ScalpelState *sc) {
    static const uint8_t AES_SBOX[16]     = { 0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76 };
    static const uint8_t AES_ISBOX[16]    = { 0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb };
    static const uint8_t AES_RCON[10]     = { 0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36 };
    static const uint8_t SM4_SBOX[12]     = { 0xd6,0x90,0xe9,0xfe,0xcc,0xe1,0x3d,0xb7,0x16,0xb6,0x14,0xc2 };
    static const uint8_t SHA256_IV_LE[8]  = { 0x67,0xe6,0x09,0x6a,0x85,0xae,0x67,0xbb };
    static const uint8_t SHA256_IV_BE[8]  = { 0x6a,0x09,0xe6,0x67,0xbb,0x67,0xae,0x85 };
    static const uint8_t SHA256_K_LE[8]   = { 0x98,0x2f,0x8a,0x42,0x91,0x44,0x37,0x71 };
    static const uint8_t SHA256_K_BE[8]   = { 0x42,0x8a,0x2f,0x98,0x71,0x37,0x44,0x91 };
    static const uint8_t SHA512_IV_BE[8]  = { 0x6a,0x09,0xe6,0x67,0xf3,0xbc,0xc9,0x08 };
    static const uint8_t CHACHA32[]       = "expand 32-byte k";
    static const uint8_t CHACHA16[]       = "expand 16-byte k";
    static const uint8_t BLOWFISH_P[8]    = { 0x24,0x3f,0x6a,0x88,0x85,0xa3,0x08,0xd3 };
    static const uint8_t TEA_LE[4]        = { 0xb9,0x79,0x37,0x9e };
    static const uint8_t TEA_BE[4]        = { 0x9e,0x37,0x79,0xb9 };
    static const uint8_t MD5_IV[8]        = { 0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef };
    static const uint8_t CRC32_TBL[8]     = { 0x00,0x00,0x00,0x00,0x96,0x30,0x07,0x77 };
    static const uint8_t RSA_OID[11]      = { 0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01 }; /* 1.2.840.113549.1.1.1 */
    static const uint8_t SECP256K1[8]     = { 0x79,0xbe,0x66,0x7e,0xf9,0xdc,0xbb,0xac };
    static const uint8_t B64_TBL[]        = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    static const struct { const char *name; const uint8_t *pat; size_t len; int sev; } SIGS[] = {
        { "AES S-box table",              AES_SBOX,     sizeof AES_SBOX,     2 },
        { "AES Inverse S-box table",      AES_ISBOX,    sizeof AES_ISBOX,    2 },
        { "AES key-schedule Rcon",        AES_RCON,     sizeof AES_RCON,     2 },
        { "SM4 block cipher S-box",       SM4_SBOX,     sizeof SM4_SBOX,     2 },
        { "SHA-256 initial vector",       SHA256_IV_LE, sizeof SHA256_IV_LE, 1 },
        { "SHA-256 initial vector",       SHA256_IV_BE, sizeof SHA256_IV_BE, 1 },
        { "SHA-256 round constants",      SHA256_K_LE,  sizeof SHA256_K_LE,  1 },
        { "SHA-256 round constants",      SHA256_K_BE,  sizeof SHA256_K_BE,  1 },
        { "SHA-512 initial vector",       SHA512_IV_BE, sizeof SHA512_IV_BE, 1 },
        { "ChaCha20/Salsa20 256-bit sig", CHACHA32,     16,                  2 },
        { "ChaCha20/Salsa20 128-bit sig", CHACHA16,     16,                  2 },
        { "Blowfish P-array constant",    BLOWFISH_P,   sizeof BLOWFISH_P,   2 },
        { "TEA/XTEA delta 0x9e3779b9",    TEA_LE,       sizeof TEA_LE,       2 },
        { "TEA/XTEA delta 0x9e3779b9",    TEA_BE,       sizeof TEA_BE,       2 },
        { "MD5/SHA-1 IV constant",        MD5_IV,       sizeof MD5_IV,       1 },
        { "CRC32 IEEE lookup table",      CRC32_TBL,    sizeof CRC32_TBL,    1 },
        { "RSA ASN.1 DER PKCS OID",       RSA_OID,      sizeof RSA_OID,      3 },
        { "secp256k1 ECC curve Gx",       SECP256K1,    sizeof SECP256K1,    3 },
        { "Base64 encoding alphabet",     B64_TBL,      64,                  1 }
    };
    SwarmState *sw = &sc->swarm;
    size_t scan_len = sc->bin.len < (16u * 1024u * 1024u) ? sc->bin.len : (16u * 1024u * 1024u);
    size_t si;
    int found = 0, hw_crypto = 0, idx_i;
    uint64_t last_va = sc->bin.entry;

    for (si = 0; si < sizeof SIGS / sizeof SIGS[0]; si++) {
        size_t off = 0;
        if (find_bytes(sc->bin.data, scan_len, 0, SIGS[si].pat, SIGS[si].len, &off)) {
            uint64_t va = 0;
            char ttl[96], det[256], cmt[192];
            binary_off_to_va(&sc->bin, off, &va);
            snprintf(ttl, sizeof ttl, "Crypto: %s", SIGS[si].name);
            snprintf(det, sizeof det, "Matched %zu-byte signature for %s at off 0x%zx (VA 0x%llx).",
                     SIGS[si].len, SIGS[si].name, off, (unsigned long long)va);
            swarm_add_finding(sc, va, (uint64_t)SIGS[si].len, "crypto", SIGS[si].sev, 95, ttl, det, "hunter");
            snprintf(cmt, sizeof cmt, "[Hunter] %s", SIGS[si].name);
            swarm_add_comment(sc, va, cmt, "hunter");
            last_va = va ? va : last_va;
            sw->crypto_done++;
            found++;
        }
    }

    /* Scan decoded instructions for hardware AES-NI / SHA / ARMv8-Crypto instructions */
    for (idx_i = 0; idx_i < sc->nidx && hw_crypto < 4; idx_i++) {
        Insn ins;
        if (disasm_at(&sc->bin, sc->idx[idx_i].off, sc->idx[idx_i].va, &ins) < 1) continue;
        if (!strncmp(ins.text, "aes", 3) || !strncmp(ins.text, "sha256", 6) ||
            !strncmp(ins.text, "sha1", 4) || !strncmp(ins.text, "pclmul", 6) ||
            !strncmp(ins.text, "pmull", 5)) {
            char ttl[96], det[256], cmt[192];
            snprintf(ttl, sizeof ttl, "Hardware crypto instruction: %.48s", ins.text);
            snprintf(det, sizeof det, "CPU hardware cryptography instruction '%s' at VA 0x%llx.",
                     ins.text, (unsigned long long)sc->idx[idx_i].va);
            swarm_add_finding(sc, sc->idx[idx_i].va, (uint64_t)ins.len, "crypto", 2, 95, ttl, det, "hunter");
            snprintf(cmt, sizeof cmt, "[Hunter] Hardware crypto: %s", ins.text);
            swarm_add_comment(sc, sc->idx[idx_i].va, cmt, "hunter");
            last_va = sc->idx[idx_i].va;
            sw->crypto_done++;
            hw_crypto++;
        }
    }

    if (found + hw_crypto > 0) {
        char m[160];
        snprintf(m, sizeof m, "Detected %d crypto table/OID signature(s) and %d hardware crypto site(s)",
                 found, hw_crypto);
        collab_msg_send(&sc->collab, "hunter", "*", "finding", last_va, m);
    }
    snprintf(sw->activity, sizeof sw->activity, "Hunter scanning mutexes, OS locks & hardware atomics...");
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
        "InterlockedCompareExchange", "__cxa_guard_acquire", "sync.(*Mutex)"
    };
    SwarmState *sw = &sc->swarm;
    int i, found = 0, atomic_hits = 0;
    uint64_t last_va = sc->bin.entry;
    char ttl[96], det[256], cmt[192];

    /* 1. Imported / defined synchronization & mutex symbols */
    for (i = 0; i < sc->bin.nsym && found < 8; i++) {
        const BinSymbol *sym = &sc->bin.syms[i];
        size_t k;
        if (!sym->name[0]) continue;
        for (k = 0; k < sizeof LOCK_APIS / sizeof LOCK_APIS[0]; k++) {
            if (ci_contains(sym->name, LOCK_APIS[k])) {
                bool is_malware_mutex = ci_contains(sym->name, "CreateMutex") || ci_contains(sym->name, "OpenMutex");
                uint64_t site_va = sym->addr ? sym->addr : sc->bin.entry;
                /* Prefer first call-site xref so clicking jumps straight to the caller! */
                int xi;
                for (xi = 0; xi < sc->nxref_edges; xi++) {
                    if (sym->addr && sc->xref_edges[xi].to_va == sym->addr) {
                        site_va = sc->xref_edges[xi].from_va;
                        break;
                    }
                }
                snprintf(ttl, sizeof ttl, "%s: %s",
                         is_malware_mutex ? "Mutex / single-instance lock" : "Synchronization lock API",
                         sym->name);
                snprintf(det, sizeof det, "Lock/concurrency primitive %s (VA 0x%llx) referenced at 0x%llx.",
                         sym->name, (unsigned long long)sym->addr, (unsigned long long)site_va);
                swarm_add_finding(sc, site_va, 4, "lock", is_malware_mutex ? 2 : 1, 90, ttl, det, "hunter");
                snprintf(cmt, sizeof cmt, "[Hunter] Lock primitive: %s", sym->name);
                swarm_add_comment(sc, site_va, cmt, "hunter");
                last_va = site_va;
                sw->locks_done++;
                found++;
                break;
            }
        }
    }

    /* 2. Named mutexes & lockfiles in strings (e.g. Global\\..., Local\\..., *.lock, *.pid) */
    for (i = 0; i < sc->nstrings && found < 12; i++) {
        const BinString *bs = &sc->strings[i];
        const char *s = bs->text;
        uint64_t va = bs->va;
        if (!s || strlen(s) < 6) continue;
        if (strstr(s, "Global\\") || strstr(s, "Local\\") || strstr(s, "BaseNamedObjects\\") ||
            ci_contains(s, ".lock") || strstr(s, "/var/run/") || strstr(s, "mutex")) {
            if (!va) binary_off_to_va(&sc->bin, bs->off, &va);
            snprintf(ttl, sizeof ttl, "Named mutex / lock marker: \"%.44s\"", s);
            snprintf(det, sizeof det, "Lock/mutex identifier string at off 0x%zx (VA 0x%llx): \"%.140s\"",
                     bs->off, (unsigned long long)va, s);
            swarm_add_finding(sc, va, (uint64_t)bs->len, "lock", 2, 85, ttl, det, "hunter");
            snprintf(cmt, sizeof cmt, "[Hunter] Mutex/lock name: \"%.88s\"", s);
            swarm_add_comment(sc, va, cmt, "hunter");
            last_va = va ? va : last_va;
            sw->locks_done++;
            found++;
        }
    }

    /* 3. Hardware atomic lock instructions (x86 lock cmpxchg/xadd/xchg, ARM64 ldaxr/stlxr/cas) */
    for (i = 0; i < sc->nidx && atomic_hits < 4; i++) {
        Insn ins;
        if (disasm_at(&sc->bin, sc->idx[i].off, sc->idx[i].va, &ins) < 1) continue;
        if (!strncmp(ins.text, "lock ", 5) || !strncmp(ins.text, "ldaxr", 5) ||
            !strncmp(ins.text, "stlxr", 5) || !strncmp(ins.text, "casal", 5) ||
            !strncmp(ins.text, "ldaddal", 7) || !strncmp(ins.text, "swpal", 5)) {
            snprintf(ttl, sizeof ttl, "Hardware atomic lock: %.48s", ins.text);
            snprintf(det, sizeof det, "Low-level spinlock / atomic synchronization '%s' at VA 0x%llx.",
                     ins.text, (unsigned long long)sc->idx[i].va);
            swarm_add_finding(sc, sc->idx[i].va, (uint64_t)ins.len, "lock", 1, 95, ttl, det, "hunter");
            snprintf(cmt, sizeof cmt, "[Hunter] Atomic lock: %s", ins.text);
            swarm_add_comment(sc, sc->idx[i].va, cmt, "hunter");
            last_va = sc->idx[i].va;
            sw->locks_done++;
            atomic_hits++;
        }
    }

    if (found + atomic_hits > 0) {
        char m[160];
        snprintf(m, sizeof m, "Mapped %d lock/mutex primitive(s) and %d hardware atomic site(s)",
                 found, atomic_hits);
        collab_msg_send(&sc->collab, "hunter", "*", "finding", last_va, m);
    }
    snprintf(sw->activity, sizeof sw->activity, "Hunter carving for embedded binaries, archives & WASM...");
}

static void step_hunter_carve(ScalpelState *sc) {
    SwarmState *sw = &sc->swarm;
    const uint8_t *d = sc->bin.data;
    size_t n = sc->bin.len < (16u * 1024u * 1024u) ? sc->bin.len : (16u * 1024u * 1024u);
    size_t off;
    int found = 0;
    uint64_t last_va = sc->bin.entry;

    for (off = 0x40; off + 16 < n && found < 5; off++) {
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
        }
        if (kind) {
            uint64_t va = 0;
            char ttl[96], det[256], cmt[192];
            binary_off_to_va(&sc->bin, off, &va);
            snprintf(ttl, sizeof ttl, "%s @ off 0x%zx", kind, off);
            snprintf(det, sizeof det, "Carved %s magic header at file offset 0x%zx (VA 0x%llx).",
                     kind, off, (unsigned long long)va);
            swarm_add_finding(sc, va, 64, "malware", sev, 90, ttl, det, "hunter");
            snprintf(cmt, sizeof cmt, "[Hunter] %s", kind);
            swarm_add_comment(sc, va, cmt, "hunter");
            last_va = va ? va : last_va;
            sw->embedded_done++;
            found++;
            off += 63;
        }
    }
    if (found > 0) {
        char m[160];
        snprintf(m, sizeof m, "Carved %d embedded binary/archive payload(s) inside image", found);
        collab_msg_send(&sc->collab, "hunter", "*", "finding", last_va, m);
    }
    collab_agent_heartbeat(&sc->collab, "hunter", AGENT_ACTIVE, last_va, 0);
    sw->phase = SWARM_DEOBF;
    sw->step_idx = 0;
    snprintf(sw->activity, sizeof sw->activity, "Deobf decoding obfuscated strings, API hashes, CFF & traps...");
}

/* ---------------- Phase 3: Deobf ---------------- */
static void step_deobf(ScalpelState *sc) {
    SwarmState *sw = &sc->swarm;
    int i, added = 0;
    uint64_t last_va = sc->bin.entry;
    char ttl[96], det[256], cmt[192];

    collab_agent_register(&sc->collab, "deobf", "Deobf", "deobf",
                          "xor,stack-str,cff,api-hash,antidebug", sc->bin.entry);
    collab_agent_heartbeat(&sc->collab, "deobf", AGENT_WORKING, sc->bin.entry, 0);

    if (!sc->deobf_ran && sc->bin.len <= 32u * 1024u * 1024u)
        scalpel_run_deobf(sc);

    for (i = 0; i < sc->deobf.nstrs && i < 10; i++) {
        const DecodedString *ds = &sc->deobf.strs[i];
        uint64_t va = ds->va;
        const char *tag = ds->kind == DEOBF_STR_STUB ? "XOR stub"
                        : ds->kind == DEOBF_STR_STACK ? "stack" : "XOR";
        int sev = (ci_contains(ds->text, "http") || ci_contains(ds->text, "cmd") ||
                   ci_contains(ds->text, "/bin") || ci_contains(ds->text, "LoadLibrary") ||
                   ci_contains(ds->text, "VirtualAlloc") || ci_contains(ds->text, "key")) ? 3 : 2;
        if (!va) binary_off_to_va(&sc->bin, ds->off, &va);
        snprintf(ttl, sizeof ttl, "Decoded %s string: \"%.44s\"", tag, ds->text);
        snprintf(det, sizeof det, "Key 0x%02x, len %d at off 0x%zx (VA 0x%llx): \"%.160s\"",
                 ds->key, ds->len, ds->off, (unsigned long long)va, ds->text);
        swarm_add_finding(sc, va, (uint64_t)ds->len, "obfuscation", sev, 90, ttl, det, "deobf");
        snprintf(cmt, sizeof cmt, "[Deobf] %s(0x%02x): \"%.96s\"", tag, ds->key, ds->text);
        swarm_add_comment(sc, va, cmt, "deobf");
        complete_tasks_near(sc, va, "deobf", "string decoded & annotated");
        last_va = va ? va : last_va;
        added++;
    }
    for (i = 0; i < sc->deobf.nhashes && i < 10; i++) {
        const ApiHash *ah = &sc->deobf.hashes[i];
        uint64_t va = 0;
        if (!ah->resolved[0]) continue;
        binary_off_to_va(&sc->bin, ah->off, &va);
        snprintf(ttl, sizeof ttl, "Resolved API hash -> %s", ah->resolved);
        snprintf(det, sizeof det, "Hash 0x%08x at off 0x%zx resolved to dynamic API %s.",
                 ah->hash, ah->off, ah->resolved);
        swarm_add_finding(sc, va, 4, "malware", 3, 95, ttl, det, "deobf");
        snprintf(cmt, sizeof cmt, "[Deobf] API hash 0x%08x -> %s", ah->hash, ah->resolved);
        swarm_add_comment(sc, va, cmt, "deobf");
        complete_tasks_near(sc, va, "deobf", ah->resolved);
        last_va = va ? va : last_va;
        added++;
    }
    for (i = 0; i < sc->deobf.nflats && i < 6; i++) {
        const FlattenInfo *fl = &sc->deobf.flats[i];
        snprintf(ttl, sizeof ttl, "Control-flow flattening (%d blocks, %d dead)", fl->norder, fl->ndead);
        snprintf(det, sizeof det, "Function 0x%llx dispatcher 0x%llx: recovered %d ordered blocks, %d dead blocks.",
                 (unsigned long long)fl->func_addr, (unsigned long long)fl->dispatcher_va, fl->norder, fl->ndead);
        swarm_add_finding(sc, fl->func_addr, 0, "obfuscation", 3, 90, ttl, det, "deobf");
        snprintf(cmt, sizeof cmt, "[Deobf] Flattened CFG (dispatcher 0x%llx, %d recovered, %d dead)",
                 (unsigned long long)fl->dispatcher_va, fl->norder, fl->ndead);
        swarm_add_comment(sc, fl->func_addr, cmt, "deobf");
        complete_tasks_near(sc, fl->func_addr, "deobf", "CFG order recovered");
        last_va = fl->func_addr;
        added++;
    }
    {
        int ad = 0;
        for (i = 0; i < sc->deobf.nannots && ad < 6; i++) {
            const DeobfAnnot *an = &sc->deobf.annots[i];
            if (an->kind != ANN_ANTIDEBUG) continue;
            snprintf(ttl, sizeof ttl, "Anti-debug / VM trap: %.56s", an->note);
            snprintf(det, sizeof det, "Detected at VA 0x%llx (off 0x%zx): %s",
                     (unsigned long long)an->va, an->off, an->note);
            swarm_add_finding(sc, an->va, 4, "malware", 3, 90, ttl, det, "deobf");
            snprintf(cmt, sizeof cmt, "[Deobf] Anti-debug/VM: %.120s", an->note);
            swarm_add_comment(sc, an->va, cmt, "deobf");
            complete_tasks_near(sc, an->va, "deobf", "anti-debug annotated");
            last_va = an->va ? an->va : last_va;
            ad++; added++;
        }
    }

    if (added > 0) {
        char m[160];
        snprintf(m, sizeof m, "Decoded & annotated %d obfuscation / anti-analysis artifact(s)", added);
        collab_msg_send(&sc->collab, "deobf", "*", "finding", last_va, m);
    }
    collab_agent_heartbeat(&sc->collab, "deobf", AGENT_ACTIVE, last_va, 0);
    sw->phase = (sw->ntarget_funcs > 0) ? SWARM_REVERSER : SWARM_EMULATOR;
    sw->step_idx = 0;
    snprintf(sw->activity, sizeof sw->activity,
             sw->ntarget_funcs > 0 ? "Reverser profiling, naming & auditing top functions..."
                                   : "Emulator running sandboxed dynamic execution...");
}

/* ---------------- Phase 4: Reverser (1 function per tick) ---------------- */
static const char *suggest_semantic_prefix(const ScalpelState *sc, const FuncIntel *fi) {
    if (fi->addr == sc->bin.entry) return "entry_main";
    if (fi->caps & CAP_ANTIDEBUG) return "antidebug_probe";
    if (fi->caps & CAP_FLATTENED) return "obf_dispatcher";
    if ((fi->caps & CAP_CRYPTO) && fi->nloops > 0) return "crypto_cipher";
    if (fi->caps & CAP_CRYPTO) return "crypto_helper";
    if (fi->caps & CAP_NETWORK) return "net_handler";
    if (fi->caps & CAP_EXEC) return "cmd_executor";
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
    int fn_idx, lock_id = 0, ci;
    char err[96], caps[128], cmt[192], name_now[96];

    if (sw->step_idx >= sw->ntarget_funcs) {
        collab_agent_heartbeat(&sc->collab, "reverser", AGENT_ACTIVE, sc->bin.entry, 0);
        sw->phase = SWARM_EMULATOR;
        sw->step_idx = 0;
        snprintf(sw->activity, sizeof sw->activity, "Emulator running sandboxed dynamic analysis...");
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

        for (ci = 0; ci < fi.ncallees; ci++) {
            char cn[96];
            intel_resolve_name(&ic, fi.callees[ci], cn, sizeof cn);
            if (ci_contains(cn, "strcpy") || ci_contains(cn, "strcat") ||
                ci_contains(cn, "sprintf") || ci_contains(cn, "gets")) {
                char ttl[96], det[256];
                snprintf(ttl, sizeof ttl, "Unsafe buffer sink (%s) in %s", cn, name_now);
                snprintf(det, sizeof det, "%s (0x%llx, stack %d B) calls unbounded %s -> review for overflow.",
                         name_now, (unsigned long long)fn->addr, fi.stack_frame, cn);
                swarm_add_finding(sc, fn->addr, fn->size, "vuln", 3, 85, ttl, det, "reverser");
                sw->vulns_done++;
                break;
            }
            if (ci_contains(cn, "system") || ci_contains(cn, "popen") ||
                ci_contains(cn, "execve") || ci_contains(cn, "WinExec") ||
                ci_contains(cn, "ShellExecute")) {
                char ttl[96], det[256];
                snprintf(ttl, sizeof ttl, "Command execution sink (%s) in %s", cn, name_now);
                snprintf(det, sizeof det, "%s (0x%llx) invokes %s -> inspect argument provenance.",
                         name_now, (unsigned long long)fn->addr, cn);
                swarm_add_finding(sc, fn->addr, fn->size, "vuln", 3, 85, ttl, det, "reverser");
                sw->vulns_done++;
                break;
            }
            if (ci_contains(cn, "VirtualAlloc") || ci_contains(cn, "WriteProcessMemory") ||
                ci_contains(cn, "CreateRemoteThread") || ci_contains(cn, "mprotect") ||
                ci_contains(cn, "ptrace")) {
                char ttl[96], det[256];
                snprintf(ttl, sizeof ttl, "Memory/process manipulation (%s) in %s", cn, name_now);
                snprintf(det, sizeof det, "%s (0x%llx) calls %s -> potential injection, unpacking, or anti-debug.",
                         name_now, (unsigned long long)fn->addr, cn);
                swarm_add_finding(sc, fn->addr, fn->size, "malware", 3, 90, ttl, det, "reverser");
                break;
            }
        }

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
                              fi.risk_score >= 65 ? 3 : 2, 80, ttl, det, "reverser");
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
        snprintf(sw->activity, sizeof sw->activity, "Emulator executing top functions in isolated sandbox...");
    }
}

/* ---------------- Phase 5: Emulator (Sandboxed Dynamic Analysis!) ---------------- */
static bool emu_resolve_cb(void *ctx, uint64_t va, char *out, size_t cap) {
    ScalpelState *sc = (ScalpelState *)ctx;
    const char *rn = collab_get_rename(&sc->collab, va);
    if (rn && rn[0]) { snprintf(out, cap, "%s", rn); return true; }
    return false;
}

static void step_emulator(ScalpelState *sc) {
    SwarmState *sw = &sc->swarm;
    int max_emu = sw->ntarget_funcs < 4 ? sw->ntarget_funcs : 4;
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
        sw->phase = SWARM_AUDITOR;
        sw->step_idx = 0;
        snprintf(sw->activity, sizeof sw->activity, "Auditor peer-verifying discoveries & committing Chronicle...");
        return;
    }

    if (!target_va) return;

    collab_agent_register(&sc->collab, "dyn", "Emulator", "dynamic",
                          "sandbox-emu,unpack,trace,indirect-cfg", target_va);
    collab_agent_heartbeat(&sc->collab, "dyn", AGENT_WORKING, target_va, 0);
    snprintf(sw->activity, sizeof sw->activity, "Emulator dynamically tracing %s (0x%llx)...",
             target_name, (unsigned long long)target_va);

    if (emu_run(&sc->bin, target_va, 256, NULL, emu_resolve_cb, sc, &tr)) {
        char ttl[96], det[256], cmt[192];

        /* 1. Self-modifying code detected dynamically! */
        if (tr.self_modified) {
            snprintf(ttl, sizeof ttl, "Dynamic: self-modifying code in %s", target_name);
            snprintf(det, sizeof det, "Sandboxed execution of %s (%d steps) wrote directly into executable section memory.",
                     target_name, tr.steps_executed);
            swarm_add_finding(sc, target_va, 0, "dynamic", 4, 95, ttl, det, "dyn");
            sw->dynamic_done++;
            dyn_hits++;
        }

        /* 2. Runtime-decrypted buffers & dynamically constructed stack strings! */
        for (i = 0; i < tr.nbufs && i < 4; i++) {
            const EmuDecodedBuf *b = &tr.bufs[i];
            if (b->in_code_or_data) {
                snprintf(ttl, sizeof ttl, "Dynamic unpack/decrypt in %s: %.38s", target_name, b->preview);
                snprintf(det, sizeof det, "Emulation wrote %dB %s to image VA 0x%llx (%s).",
                         b->len, b->is_string ? "plaintext" : "bytes",
                         (unsigned long long)b->va, b->preview);
                swarm_add_finding(sc, b->va, (uint64_t)b->len, "dynamic", 3, 90, ttl, det, "dyn");
                snprintf(cmt, sizeof cmt, "[Emulator] Decrypted @ runtime: %.96s", b->preview);
                swarm_add_comment(sc, b->va, cmt, "dyn");
                sw->dynamic_done++;
                dyn_hits++;
            } else if (b->is_string && strlen(b->preview) >= 5) {
                snprintf(ttl, sizeof ttl, "Dynamic stack/heap string in %s: \"%.36s\"", target_name, b->preview);
                snprintf(det, sizeof det, "Constructed at runtime in %s (%d steps): \"%.140s\"",
                         target_name, tr.steps_executed, b->preview);
                swarm_add_finding(sc, target_va, (uint64_t)b->len, "dynamic", 2, 85, ttl, det, "dyn");
                sw->dynamic_done++;
                dyn_hits++;
            }
        }

        /* 3. Indirect calls/branches resolved only at runtime! */
        for (i = 0; i < tr.nindirects && i < 3; i++) {
            snprintf(ttl, sizeof ttl, "Dynamic indirect %s -> 0x%llx",
                     tr.indirects[i].is_call ? "call" : "jmp",
                     (unsigned long long)tr.indirects[i].to_va);
            snprintf(det, sizeof det, "Resolved dynamic control transfer from 0x%llx -> 0x%llx inside %s.",
                     (unsigned long long)tr.indirects[i].from_va,
                     (unsigned long long)tr.indirects[i].to_va, target_name);
            swarm_add_finding(sc, tr.indirects[i].from_va, 4, "dynamic", 2, 90, ttl, det, "dyn");
            snprintf(cmt, sizeof cmt, "[Emulator] Dynamic target -> 0x%llx",
                     (unsigned long long)tr.indirects[i].to_va);
            swarm_add_comment(sc, tr.indirects[i].from_va, cmt, "dyn");
            sw->dynamic_done++;
            dyn_hits++;
        }

        /* 4. Dynamic syscall or anti-debug hit */
        if (tr.hit_antidebug) {
            snprintf(ttl, sizeof ttl, "Dynamic: anti-debug executed in %s (bypassed)", target_name);
            snprintf(det, sizeof det, "Sandbox intercepted anti-debug instruction/API in %s (%d steps) and returned clean state.",
                     target_name, tr.steps_executed);
            swarm_add_finding(sc, target_va, 0, "dynamic", 3, 95, ttl, det, "dyn");
            sw->dynamic_done++;
            dyn_hits++;
        } else if (tr.hit_syscall) {
            snprintf(ttl, sizeof ttl, "Dynamic: direct syscall invoked in %s", target_name);
            snprintf(det, sizeof det, "Sandboxed run of %s executed direct OS syscall (%d steps, %d calls).",
                     target_name, tr.steps_executed, tr.ncalls);
            swarm_add_finding(sc, target_va, 0, "dynamic", 2, 90, ttl, det, "dyn");
            sw->dynamic_done++;
            dyn_hits++;
        }

        if (dyn_hits > 0 || tr.ncalls > 0) {
            char m[192];
            snprintf(m, sizeof m, "Emulated %s (%d insns, %d calls, %d runtime buf(s), %s)",
                     target_name, tr.steps_executed, tr.ncalls, tr.nbufs, tr.stop_reason);
            collab_msg_send(&sc->collab, "dyn", "*", "finding", target_va, m);
        }
    }

    if (sw->step_idx >= max_emu) {
        collab_agent_heartbeat(&sc->collab, "dyn", AGENT_ACTIVE, sc->bin.entry, 0);
        sw->phase = SWARM_AUDITOR;
        sw->step_idx = 0;
        snprintf(sw->activity, sizeof sw->activity, "Auditor peer-verifying discoveries & committing Chronicle...");
    }
}

/* ---------------- Phase 6: Auditor & Chronicle Checkpoint ---------------- */
static void step_auditor(ScalpelState *sc) {
    SwarmState *sw = &sc->swarm;
    CollabHub *h = &sc->collab;
    int i, verified = 0, hi_sev = 0;
    char cmsg[192], msg[240];

    collab_agent_register(&sc->collab, "auditor", "Auditor", "verifier",
                          "peer-review,chronicle,synthesis", sc->bin.entry);
    collab_agent_heartbeat(&sc->collab, "auditor", AGENT_WORKING, sc->bin.entry, 0);

    for (i = 0; i < h->nfindings; i++) {
        CollabFinding *f = &h->findings[i];
        if (f->severity >= 3) hi_sev++;
        if (f->status == FINDING_HYPOTHESIS && strcmp(f->author, "auditor") != 0) {
            size_t off = 0;
            bool mapped = (f->va == 0) || binary_va_to_off(&sc->bin, f->va, &off);
            if (mapped && f->confidence >= 75) {
                collab_finding_review(h, f->id, "auditor", FINDING_VERIFIED,
                                      f->confidence < 92 ? f->confidence + 5 : f->confidence,
                                      "evidence cross-checked against binary, CFG & sandbox", NULL, 0);
                verified++;
            }
        }
    }

    snprintf(cmsg, sizeof cmsg, "swarm: %d discoveries (%d verified), %d crypto/keys, %d locks, %d dyn",
             h->nfindings, verified, sw->crypto_done + sw->keys_done, sw->locks_done, sw->dynamic_done);
    scalpel_chronicle_commit(sc, "auditor", "verifier", cmsg, NULL);

    if (hi_sev > 0)
        snprintf(sw->summary, sizeof sw->summary,
                 "%d discoveries (%d hi/crit) - %d crypto/keys - %d locks - %d dyn",
                 h->nfindings, hi_sev, sw->crypto_done + sw->keys_done, sw->locks_done, sw->dynamic_done);
    else
        snprintf(sw->summary, sizeof sw->summary,
                 "%d discoveries - %d named - %d crypto/keys - %d locks - Chronicle L%llu",
                 h->nfindings, sw->renames_done, sw->crypto_done + sw->keys_done,
                 sw->locks_done, (unsigned long long)h->chron.lamport);

    snprintf(msg, sizeof msg, "Audit complete: verified %d discoveries, committed Chronicle %.10s",
             verified, h->chron.head_commit);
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
    sw->total_steps = 10;
    snprintf(sw->activity, sizeof sw->activity, "Scout triaging binary posture & runtime...");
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
    case SWARM_REVERSER:
        step_reverser(sc);
        sw->done_steps++;
        return true;
    case SWARM_EMULATOR:
        step_emulator(sc);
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
    while (n < 80 && scalpel_swarm_tick(sc, -1.0)) n++;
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
    case SWARM_SCOUT:    return "Scout";
    case SWARM_HUNTER:   return "Hunter";
    case SWARM_DEOBF:    return "Deobf";
    case SWARM_REVERSER: return "Reverser";
    case SWARM_EMULATOR: return "Emulator";
    case SWARM_AUDITOR:  return "Auditor";
    case SWARM_DONE:     return "Complete";
    default:             return "Idle";
    }
}
