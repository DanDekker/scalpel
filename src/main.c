/* main.c - entry point.
     scalpel [file] [--session p] [--listen [port]]    GUI (+ optional live MCP hub)
     scalpel --mcp [file] [--session p]                headless stdio MCP server
     scalpel --mcp-http [port] [file] [--session p]    multi-agent HTTP/SSE MCP + Chronicle hub
     scalpel --dump [file]                             headless analysis dump
     scalpel --triage [file]                           headless security triage report
     scalpel --decompile <func_or_va> [file]           headless structured pseudocode dump
     scalpel --report [file] [--session p]             export Markdown RE + multi-agent report
     scalpel --swarm [file] [--session p] [--report-out p] [--chronicle-out p]
                                                       run autonomous 8-phase RE swarm
     scalpel --write-demo p                            write synthetic demo ELF to p */
#include "app.h"
#include "scalpel_state.h"
#include "scalpel_mcp.h"
#include "scalpel_net.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

static int dump_binary(BinaryFile *b) {
    int i, shown;
    BinString *strs = NULL;
    BinFunction *funcs = NULL;
    Xref *xrefs = NULL;
    Xref *dxrefs = NULL;
    InsnIdx *idx = NULL;
    int nstr = 0, nfunc = 0, nxref = 0, nidx = 0, ndxref = 0;
    /* SCALPEL_DUMP_ALL=1 lifts the per-list display caps (default 40) */
    const char *dump_all = getenv("SCALPEL_DUMP_ALL");
    int lim = (dump_all && dump_all[0] && strcmp(dump_all, "0")) ? INT_MAX : 40;
    int dlim = lim == INT_MAX ? INT_MAX : 12;
    int flim = lim == INT_MAX ? INT_MAX : 4;
    EntropyInfo ent;
    printf("format:  %s\n", binary_format_name(b->format));
    printf("arch:    %s%s\n", binary_arch_name(b->arch), b->little_endian ? "" : " (big-endian)");
    if (b->slices[0]) printf("slices:  %s\n", b->slices);
    if (b->target[0]) printf("target:     %s\n", b->target);
    printf("size:    %zu bytes\n", b->len);
    {
        const BinSymbol *esym = b->entry ? binary_symbol_at(b, b->entry) : NULL;
        printf("entry:   0x%llx%s%s%s\n", (unsigned long long)b->entry,
               esym && esym->name[0] ? " (" : "", esym ? esym->name : "",
               esym && esym->name[0] ? ")" : "");
    }
    printf("image base: 0x%llx\n", (unsigned long long)b->image_base);
    if (b->pdb_path[0]) printf("pdb:        %s\n", b->pdb_path);
    if (b->build_id[0]) printf("build-id:   %s\n", b->build_id);
    if (b->debuglink[0]) printf("debuglink:  %s\n", b->debuglink);
    if (b->debugaltlink[0]) printf("debugaltlink: %s\n", b->debugaltlink);
    if (b->soname[0]) printf("soname:     %s\n", b->soname);
    if (b->libs[0]) printf("libs:       %s\n", b->libs);
    if (b->rpath[0]) printf("rpath:      %s\n", b->rpath);
    if (b->codesig_size) printf("codesig:    %llu bytes @0x%llx\n",
                                (unsigned long long)b->codesig_size,
                                (unsigned long long)b->codesig_off);
    if (b->load_error[0]) printf("note:    %s\n", b->load_error);
    printf("\nsections (%d):\n", b->nsec);
    for (i = 0; i < b->nsec; i++) {
        const BinSection *s = &b->secs[i];
        printf("  %-16s VA 0x%016llx  off 0x%08llx  size 0x%06llx  %c%c%c\n",
               s->name[0] ? s->name : "(unnamed)",
               (unsigned long long)s->vaddr, (unsigned long long)s->file_off,
               (unsigned long long)s->file_size,
               (s->flags & BIN_SEC_READ) ? 'R' : '-',
               (s->flags & BIN_SEC_WRITE) ? 'W' : '-',
               (s->flags & BIN_SEC_EXEC) ? 'X' : '-');
    }
    printf("\nsymbols (%d):\n", b->nsym);
    shown = 0;
    for (i = 0; i < b->nsym && shown < lim; i++) {
        const BinSymbol *sym = &b->syms[i];
        const char *tn = sym->type == 2 ? "FUNC" : sym->type == 1 ? "OBJ " : sym->type == 0 ? "NOTYPE" : "OTHER";
        printf("  0x%016llx  %-6s %s\n", (unsigned long long)sym->addr, tn, sym->name);
        shown++;
    }
    if (b->nsym > shown) printf("  ... (%d more)\n", b->nsym - shown);

    analysis_strings(b, &strs, &nstr);
    dxrefs = analysis_data_xrefs(b, &ndxref); /* before strings: per-string ref suffixes */
    {
        int nwide = 0, k;
        for (k = 0; k < nstr; k++) if (strs[k].enc == BIN_STR_UTF16LE) nwide++;
        printf("\nstrings (%d, %d wide):\n", nstr, nwide);
    }
    for (i = 0; i < nstr && i < lim; i++) {
        char rb[24];
        int xc = analysis_xref_count_in(dxrefs, ndxref, strs[i].va, (uint64_t)strs[i].len);
        rb[0] = '\0';
        if (xc > 0) snprintf(rb, sizeof rb, " (x%d)", xc); /* refs to start or interior */
        printf("  0x%08zx  %s%s%s%s\n", strs[i].off,
               strs[i].enc == BIN_STR_UTF16LE ? "L\"" : "", strs[i].text,
               strs[i].enc == BIN_STR_UTF16LE ? "\"" : "", rb);
    }
    if (nstr > lim) printf("  ... (%d more)\n", nstr - lim);

    memset(&ent, 0, sizeof ent);
    analysis_entropy(b, &ent);
    printf("\nentropy: avg %.3f  max %.3f  (%d blocks of 256 B)\n", ent.avg, ent.max, ent.nblocks);
    analysis_free_entropy(&ent);

    nfunc = analysis_functions(b, &funcs);
    if (nfunc < 0) nfunc = 0;
    xrefs = analysis_xrefs(b, &nxref);
    printf("\nfunctions (%d):\n", nfunc);
    for (i = 0; i < nfunc && i < lim; i++) {
        int xc = analysis_xref_count_for(xrefs, nxref, funcs[i].addr);
        const char *stag = funcs[i].source == 0 ? "sym" : funcs[i].source == 2 ? "entry"
                         : funcs[i].source == 3 ? "scan" : funcs[i].source == 1 ? "call"
                         : funcs[i].source == 4 ? "pdata" : funcs[i].source == 5 ? "fstarts" : "?";
        printf("  0x%016llx  %-28s size 0x%llx  xrefs %d  src=%s\n",
               (unsigned long long)funcs[i].addr, funcs[i].name,
               (unsigned long long)funcs[i].size, xc, stag);
    }
    if (nfunc > lim) printf("  ... (%d more)\n", nfunc - lim);

    {
        int total = 0, k;
        for (k = 0; k < ndxref; k++) total += dxrefs[k].count;
        printf("\ndata xrefs: %d targets, %d references\n", ndxref, total);
    }

    {
        DeobfResults dr;
        int resolved = 0, junk = 0, opaque = 0, adbg = 0, subst = 0, k;
        memset(&dr, 0, sizeof dr);
        if (deobf_analyze(b, &dr)) {
            for (k = 0; k < dr.nhashes; k++) if (dr.hashes[k].resolved[0]) resolved++;
            for (k = 0; k < dr.nannots; k++) {
                if (dr.annots[k].kind == ANN_JUNK) junk++;
                else if (dr.annots[k].kind == ANN_OPAQUE) opaque++;
                else if (dr.annots[k].kind == ANN_ANTIDEBUG) adbg++;
                else if (dr.annots[k].kind == ANN_SUBST) subst++;
            }
            printf("\ndeobfuscation: %d decoded strings, %d flattened functions, %d api hashes (%d resolved), junk %d, opaque %d, anti-debug %d, subst %d\n",
                   dr.nstrs, dr.nflats, dr.nhashes, resolved, junk, opaque, adbg, subst);
            for (k = 0; k < dr.nstrs && k < dlim; k++)
                printf("  str[%s] off 0x%08zx key 0x%02x \"%s\"\n",
                       dr.strs[k].kind == DEOBF_STR_STUB ? "XOR"
                       : dr.strs[k].kind == DEOBF_STR_STACK ? "STK"
                       : dr.strs[k].kind == DEOBF_STR_XOR_MULTI ? "MXR"
                       : dr.strs[k].kind == DEOBF_STR_ADD ? "ADD" : "RUN",
                       dr.strs[k].off, dr.strs[k].key, dr.strs[k].text);
            for (k = 0; k < dr.nhashes && k < dlim; k++)
                printf("  hash algo %d value 0x%08x -> %s\n", dr.hashes[k].algo, dr.hashes[k].hash,
                       dr.hashes[k].resolved[0] ? dr.hashes[k].resolved : "(unresolved)");
            for (k = 0; k < dr.nflats && k < flim; k++) {
                int j2;
                printf("  flattened func 0x%llx dispatcher 0x%llx order:", (unsigned long long)dr.flats[k].func_addr,
                       (unsigned long long)dr.flats[k].dispatcher_va);
                for (j2 = 0; j2 < dr.flats[k].norder && j2 < dlim; j2++)
                    printf(" 0x%llx(state %d)", (unsigned long long)dr.flats[k].order[j2], dr.flats[k].order_state[j2]);
                printf(" dead %d\n", dr.flats[k].ndead);
            }
            deobf_free(&dr);
        }
    }
    idx = analysis_insn_index(b, &nidx);
    printf("\ninstructions indexed: %d\n", nidx);
    if (b->entry && nidx > 0) {
        size_t eoff = 0;
        printf("disassembly at entry:\n");
        if (binary_va_to_off(b, b->entry, &eoff)) {
            int k;
            size_t off = eoff;
            uint64_t va = b->entry;
            for (k = 0; k < 20 && off < b->len; k++) {
                Insn ins;
                int step = disasm_at(b, off, va, &ins);
                if (step < 1) step = 1;
                printf("  0x%016llx: %-28s ; %s\n", (unsigned long long)va, ins.text,
                       ins.is_call ? "call" : ins.is_branch ? "branch" : "");
                off += (size_t)step;
                va += (uint64_t)step;
            }
        }
    }
    free(strs);
    free(funcs);
    free(xrefs);
    free(dxrefs);
    free(idx);
    return 0;
}

static int usage_error(const char *arg) {
    fprintf(stderr, "scalpel: unexpected argument %s\n", arg);
    fprintf(stderr, "usage: scalpel [--mcp | --mcp-http [port] | --dump | --triage | --swarm | --decompile fn | --report | --write-demo path] [--session path] [--report-out path] [--chronicle-out path] [--listen [port]] [file]\n");
    return 1;
}

static bool init_headless_state(ScalpelState *sc, const char *path, const char *session) {
    scalpel_init(sc, path);
    if (path && path[0] && sc->is_demo) {
        fprintf(stderr, "scalpel: cannot open %s\n", path);
        scalpel_free(sc);
        return false;
    }
    if (session && session[0]) scalpel_set_session(sc, session);
    return true;
}

int main(int argc, char **argv) {
    const char *path = NULL;
    const char *session = NULL;
    const char *report_out = NULL;
    const char *chronicle_out = NULL;
    const char *decompile_target = NULL;
    const char *write_demo_path = NULL;
    int mode = 0; /* 0 GUI, 1 dump, 2 mcp-stdio, 3 mcp-http, 4 triage, 5 decompile, 6 report, 7 write-demo, 8 swarm */
    bool json_out = false;
    int http_port = 7777;
    int listen_port = 0;
    int i;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
            printf("Scalpel %s - Reverse Engineering Workbench, Full MCP & Chronicle Spacetime VCS\n"
                   "usage:\n"
                   "  scalpel [file] [--session S] [--listen [PORT]]  open GUI (+ optional live MCP hub)\n"
                   "  scalpel --mcp [file] [--session S]              stdio MCP JSON-RPC 2.0 server\n"
                   "  scalpel --mcp-http [PORT] [file] [--session S]  multi-agent HTTP/SSE MCP + Chronicle server\n"
                   "  scalpel --dump [file]                           print headless binary analysis\n"
                   "  scalpel --triage [file]                         print automated security triage\n"
                   "  scalpel --swarm [file] [--session S] [--report-out P] [--chronicle-out P]\n"
                   "                                                  run full 8-phase autonomous RE swarm\n"
                   "  scalpel --decompile <func|va> [file]            print structured C-like pseudocode\n"
                   "  scalpel --report [file] [--session S]           export Markdown RE & Chronicle report\n"
                   "  scalpel --write-demo PATH                       write synthetic demo ELF and exit\n"
                   "env: SCALPEL_DUMP_ALL=1 lifts --dump list caps; SCALPEL_SESSION sets default --session\n", APP_VERSION);
            return 0;
        } else if (!strcmp(argv[i], "--dump")) {
            if (mode != 0) return usage_error(argv[i]);
            mode = 1;
        } else if (!strcmp(argv[i], "--mcp")) {
            if (mode != 0) return usage_error(argv[i]);
            mode = 2;
        } else if (!strcmp(argv[i], "--mcp-http")) {
            if (mode != 0) return usage_error(argv[i]);
            mode = 3;
            if (i + 1 < argc && argv[i + 1][0] >= '0' && argv[i + 1][0] <= '9') {
                char *end = NULL;
                long pv = strtol(argv[i + 1], &end, 10);
                if (end && *end == '\0' && pv >= 0 && pv <= 65535) { http_port = (int)pv; i++; }
            }
        } else if (!strcmp(argv[i], "--triage")) {
            if (mode != 0) return usage_error(argv[i]);
            mode = 4;
        } else if (!strcmp(argv[i], "--decompile")) {
            if (mode != 0 || i + 1 >= argc) return usage_error(argv[i]);
            mode = 5;
            decompile_target = argv[++i];
        } else if (!strcmp(argv[i], "--report")) {
            if (mode != 0) return usage_error(argv[i]);
            mode = 6;
        } else if (!strcmp(argv[i], "--write-demo")) {
            if (mode != 0 || i + 1 >= argc || (argv[i + 1][0] == '-' && argv[i + 1][1] != '\0')) {
                fprintf(stderr, "usage: scalpel --write-demo <path>\n");
                return 1;
            }
            mode = 7;
            write_demo_path = argv[++i];
        } else if (!strcmp(argv[i], "--swarm")) {
            if (mode != 0) return usage_error(argv[i]);
            mode = 8;
        } else if (!strcmp(argv[i], "--json")) {
            json_out = true;
        } else if (!strcmp(argv[i], "--report-out")) {
            if (i + 1 >= argc) return usage_error(argv[i]);
            report_out = argv[++i];
        } else if (!strcmp(argv[i], "--chronicle-out")) {
            if (i + 1 >= argc) return usage_error(argv[i]);
            chronicle_out = argv[++i];
        } else if (!strcmp(argv[i], "--session")) {
            if (i + 1 >= argc) return usage_error(argv[i]);
            session = argv[++i];
        } else if (!strcmp(argv[i], "--listen")) {
            listen_port = 7777;
            if (i + 1 < argc && argv[i + 1][0] >= '0' && argv[i + 1][0] <= '9') {
                char *end = NULL;
                long pv = strtol(argv[i + 1], &end, 10);
                if (end && *end == '\0' && pv >= 0 && pv <= 65535) { listen_port = (int)pv; i++; }
            }
        } else if (argv[i][0] == '-' && argv[i][1] != '\0') {
            return usage_error(argv[i]);
        } else {
            if (path || mode == 7) return usage_error(argv[i]);
            path = argv[i];
        }
    }

    if (!session) session = getenv("SCALPEL_SESSION");

    if (mode == 7) {
        uint8_t *buf = NULL;
        size_t len = 0;
        FILE *f;
        if (!binary_make_demo(&buf, &len)) return 1;
        f = fopen(write_demo_path, "wb");
        if (!f) { fprintf(stderr, "cannot write %s\n", write_demo_path); free(buf); return 1; }
        if (len > 0 && fwrite(buf, 1, len, f) != len) {
            fprintf(stderr, "write failed: %s\n", write_demo_path);
            free(buf); fclose(f); return 1;
        }
        free(buf);
        if (fclose(f) != 0) { fprintf(stderr, "write failed: %s\n", write_demo_path); return 1; }
        printf("wrote demo ELF (%zu bytes) to %s\n", len, write_demo_path);
        return 0;
    }

    if (mode == 1) {
        BinaryFile b;
        int rc;
        memset(&b, 0, sizeof b);
        if (path) {
            if (!binary_load(&b, path)) {
                fprintf(stderr, "scalpel --dump: cannot open %s (%s)\n", path, b.load_error);
                binary_free(&b);
                return 1;
            }
        } else {
            uint8_t *buf = NULL;
            size_t len = 0;
            if (!binary_make_demo(&buf, &len) || !binary_parse(&b, buf, len)) {
                fprintf(stderr, "scalpel --dump: demo generation failed\n");
                free(buf); return 1;
            }
            free(buf);
        }
        rc = dump_binary(&b);
        binary_free(&b);
        return rc;
    }

    if (mode == 2 || mode == 3) {
        ScalpelState sc;
        int rc;
        if (!init_headless_state(&sc, path, session)) return 1;
        rc = (mode == 2) ? mcp_serve_stdio(&sc) : mcp_serve_http(&sc, http_port);
        scalpel_free(&sc);
        return rc;
    }

    if (mode == 4) {
        ScalpelState sc;
        IntelCtx ic;
        BinaryTriage tr;
        if (!init_headless_state(&sc, path, session)) return 1;
        scalpel_intel_ctx(&sc, &ic);
        intel_triage(&ic, &tr);
        printf("verdict:    %s\n", tr.verdict);
        printf("risk:       %d/100\n", tr.overall_risk);
        printf("mitigations: NX=%s PIE=%s Canary=%s RELRO=%s Fortify=%s CET=%s stripped=%s signed=%s packed=%s rwx=%d%s\n",
               tr.has_nx ? "yes" : "NO", tr.has_pie ? "yes" : "no",
               tr.has_canary ? "yes" : "no",
               tr.has_full_relro ? "full" : (tr.has_relro ? "part" : "no"),
               tr.has_fortify ? "yes" : "no", tr.has_cet ? "yes" : "no",
               tr.is_stripped ? "yes" : "no", tr.is_signed ? "yes" : "no",
               tr.likely_packed ? "YES" : "no", tr.rwx_sections,
               tr.entry_anomaly ? " ENTRY-ANOMALY" : "");
        printf("entropy:    avg %.2f max %.2f\n", tr.avg_entropy, tr.max_entropy);
        printf("top targets (%d):\n", tr.ntop_targets);
        for (i = 0; i < tr.ntop_targets; i++) {
            char caps[128];
            intel_format_caps(tr.top_targets[i].caps, caps, sizeof caps);
            printf("  0x%016llx  %-24s risk %3d  cx %2d  callers %d  callees %d  [%s]\n",
                   (unsigned long long)tr.top_targets[i].addr, tr.top_targets[i].name,
                   tr.top_targets[i].risk_score, tr.top_targets[i].complexity,
                   tr.top_targets[i].ncallers, tr.top_targets[i].ncallees, caps);
        }
        scalpel_free(&sc);
        return 0;
    }

    if (mode == 5) {
        ScalpelState sc;
        IntelCtx ic;
        const BinFunction *fn = NULL;
        uint64_t va = 0;
        char *code;
        if (!init_headless_state(&sc, path, session)) return 1;
        if (scalpel_goto_text(&sc, decompile_target)) {
            binary_off_to_va(&sc.bin, sc.cursor, &va);
            fn = scalpel_function_at(&sc, va);
        }
        if (!fn) {
            fprintf(stderr, "scalpel --decompile: function '%s' not found\n", decompile_target);
            scalpel_free(&sc);
            return 1;
        }
        scalpel_intel_ctx(&sc, &ic);
        code = (char *)malloc(65536);
        if (code) {
            intel_decompile_func(&ic, fn, code, 65536);
            fputs(code, stdout);
            free(code);
        }
        scalpel_free(&sc);
        return 0;
    }

    if (mode == 6) {
        ScalpelState sc;
        IntelCtx ic;
        BinaryTriage tr;
        char *md;
        if (!init_headless_state(&sc, path, session)) return 1;
        scalpel_intel_ctx(&sc, &ic);
        intel_triage(&ic, &tr);
        md = (char *)malloc(131072);
        if (md) {
            collab_export_report_md(&sc.collab, &sc.bin, &tr, &sc.deobf, sc.deobf_ran, md, 131072);
            fputs(md, stdout);
            free(md);
        }
        scalpel_free(&sc);
        return 0;
    }

    if (mode == 8) {
        ScalpelState sc;
        IntelCtx ic;
        BinaryTriage tr;
        if (!init_headless_state(&sc, path, session)) return 1;
        scalpel_swarm_run_all(&sc);
        if (json_out) {
            JsonBuf jb;
            jb_init(&jb);
            jb_obj_open(&jb);
            jb_kv_str(&jb, "summary", sc.swarm.summary);
            jb_kv_i64(&jb, "overall_risk", sc.swarm.overall_risk);
            jb_kv_str(&jb, "fingerprint", sc.swarm.runtime_fp);
            if (sc.swarm.import_hash[0]) jb_kv_str(&jb, "import_hash", sc.swarm.import_hash);
            jb_kv_i64(&jb, "findings", sc.collab.nfindings);
            jb_kv_i64(&jb, "verified", sc.swarm.verified_done);
            jb_kv_i64(&jb, "chains", sc.swarm.chains_done);
            jb_kv_i64(&jb, "keys", sc.swarm.keys_done);
            jb_kv_i64(&jb, "crypto", sc.swarm.crypto_done);
            jb_kv_i64(&jb, "magic", sc.swarm.magic_done);
            jb_kv_i64(&jb, "locks", sc.swarm.locks_done);
            jb_kv_i64(&jb, "iocs", sc.swarm.iocs_done);
            jb_kv_i64(&jb, "decoded_iocs", sc.swarm.decoded_iocs_done);
            jb_kv_i64(&jb, "b64", sc.swarm.b64_decoded_done);
            jb_kv_i64(&jb, "carved", sc.swarm.embedded_done);
            jb_kv_i64(&jb, "vulns", sc.swarm.vulns_done);
            jb_kv_i64(&jb, "fmt_vulns", sc.swarm.fmt_vulns_done);
            jb_kv_i64(&jb, "int_ovf", sc.swarm.int_ovf_done);
            jb_kv_i64(&jb, "reachable", sc.swarm.reachable_done);
            jb_kv_i64(&jb, "dynamic", sc.swarm.dynamic_done);
            jb_kv_u64(&jb, "overlay_off", sc.swarm.overlay_off);
            jb_kv_u64(&jb, "overlay_size", sc.swarm.overlay_size);
            jb_key(&jb, "attack_chains"); jb_arr_open(&jb);
            for (i = 0; i < sc.swarm.nchains; i++) {
                jb_obj_open(&jb);
                jb_kv_str(&jb, "name", sc.swarm.chains[i].name);
                jb_kv_i64(&jb, "severity", sc.swarm.chains[i].severity);
                jb_kv_i64(&jb, "confidence", sc.swarm.chains[i].confidence);
                jb_kv_hex64(&jb, "anchor_va", sc.swarm.chains[i].anchor_va);
                jb_kv_str(&jb, "evidence", sc.swarm.chains[i].evidence);
                jb_obj_close(&jb);
            }
            jb_arr_close(&jb);
            jb_kv_str(&jb, "chronicle_branch", sc.collab.chron.head_branch);
            jb_kv_str(&jb, "chronicle_head", sc.collab.chron.head_commit);
            jb_kv_i64(&jb, "chronicle_commits", sc.collab.chron.ncommits);
            jb_obj_close(&jb);
            fwrite(jb_str_data(&jb), 1, jb.len, stdout);
            fputc('\n', stdout);
            jb_free(&jb);
        } else {
            printf("swarm:       %s\n", sc.swarm.summary);
            printf("fingerprint: %s\n", sc.swarm.runtime_fp);
            if (sc.swarm.import_hash[0]) printf("imphash:     %s\n", sc.swarm.import_hash);
            if (sc.swarm.overlay_size > 0)
                printf("overlay:     %llu bytes @ 0x%llx\n",
                       (unsigned long long)sc.swarm.overlay_size, (unsigned long long)sc.swarm.overlay_off);
            printf("counts:      findings=%d verified=%d chains=%d keys=%d crypto=%d magic=%d locks=%d iocs=%d decoded_iocs=%d b64=%d carved=%d vulns=%d fmt=%d intovf=%d reachable=%d dyn=%d named=%d\n",
                   sc.collab.nfindings, sc.swarm.verified_done, sc.swarm.chains_done,
                   sc.swarm.keys_done, sc.swarm.crypto_done, sc.swarm.magic_done, sc.swarm.locks_done,
                   sc.swarm.iocs_done, sc.swarm.decoded_iocs_done, sc.swarm.b64_decoded_done,
                   sc.swarm.embedded_done, sc.swarm.vulns_done, sc.swarm.fmt_vulns_done, sc.swarm.int_ovf_done,
                   sc.swarm.reachable_done, sc.swarm.dynamic_done, sc.swarm.renames_done);
            if (sc.swarm.nchains > 0) {
                printf("\nattack chains (%d):\n", sc.swarm.nchains);
                for (i = 0; i < sc.swarm.nchains; i++)
                    printf("  [S%d %d%%] %s @ 0x%llx - %s\n",
                           sc.swarm.chains[i].severity, sc.swarm.chains[i].confidence,
                           sc.swarm.chains[i].name, (unsigned long long)sc.swarm.chains[i].anchor_va,
                           sc.swarm.chains[i].evidence);
            }
            printf("\nchronicle:   branch=%s head=%.12s commits=%d lamport=L%llu\n",
                   sc.collab.chron.head_branch, sc.collab.chron.head_commit,
                   sc.collab.chron.ncommits, (unsigned long long)sc.collab.chron.lamport);
        }
        if (sc.collab.session_path[0]) collab_session_save(&sc.collab);
        if (chronicle_out && chronicle_out[0]) {
            if (chron_save_file(&sc.collab.chron, chronicle_out))
                printf("wrote chronicle bundle -> %s\n", chronicle_out);
            else
                fprintf(stderr, "scalpel --swarm: failed to write chronicle bundle %s\n", chronicle_out);
        }
        if (report_out && report_out[0]) {
            char *md = (char *)malloc(131072);
            if (md) {
                FILE *rf;
                size_t mn;
                scalpel_intel_ctx(&sc, &ic);
                intel_triage(&ic, &tr);
                mn = collab_export_report_md(&sc.collab, &sc.bin, &tr, &sc.deobf, sc.deobf_ran, md, 131072);
                rf = fopen(report_out, "wb");
                if (rf) {
                    fwrite(md, 1, mn, rf);
                    fclose(rf);
                    printf("wrote markdown report -> %s (%zu bytes)\n", report_out, mn);
                } else {
                    fprintf(stderr, "scalpel --swarm: failed to write report %s\n", report_out);
                }
                free(md);
            }
        }
        scalpel_free(&sc);
        return 0;
    }

    return app_run_ex(path, session, listen_port);
}
