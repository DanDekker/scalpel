/* scalpel_mcp.c - Full MCP JSON-RPC 2.0 server implementation.
   Tools, resources, resource templates, agentic prompts, Chronicle VCS,
   multi-agent blackboard, and stdio transport. Pure first-party C99. */
#include "scalpel_mcp.h"
#include "scalpel_emu.h"
#include "app_core.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MCP_SERVER_NAME    "scalpel"
#define MCP_SERVER_VERSION "2.2.0"
#define MCP_PROTO_VERSION  "2025-03-26"

/* ---------------- JSON-RPC envelope helpers ---------------- */
static void rpc_ok_begin(JsonBuf *out, const JsonVal *id) {
    jb_obj_open(out);
    jb_kv_str(out, "jsonrpc", "2.0");
    jb_key(out, "id");
    jb_val(out, id);
    jb_key(out, "result");
}

static void rpc_err(JsonBuf *out, const JsonVal *id, int code, const char *msg) {
    jb_obj_open(out);
    jb_kv_str(out, "jsonrpc", "2.0");
    jb_key(out, "id");
    if (id) jb_val(out, id);
    else jb_null(out);
    jb_key(out, "error");
    jb_obj_open(out);
    jb_kv_i64(out, "code", code);
    jb_kv_str(out, "message", msg ? msg : "error");
    jb_obj_close(out);
    jb_obj_close(out);
}

static void tool_wrap_json(JsonBuf *out, const JsonVal *id, const JsonBuf *payload, bool is_error) {
    rpc_ok_begin(out, id);
    jb_obj_open(out);
    jb_key(out, "content");
    jb_arr_open(out);
    jb_obj_open(out);
    jb_kv_str(out, "type", "text");
    jb_kv_str(out, "text", jb_str_data(payload));
    jb_obj_close(out);
    jb_arr_close(out);
    if (is_error) jb_kv_bool(out, "isError", true);
    jb_obj_close(out);
    jb_obj_close(out);
}

static void tool_wrap_text(JsonBuf *out, const JsonVal *id, const char *text, bool is_error) {
    rpc_ok_begin(out, id);
    jb_obj_open(out);
    jb_key(out, "content");
    jb_arr_open(out);
    jb_obj_open(out);
    jb_kv_str(out, "type", "text");
    jb_kv_str(out, "text", text ? text : "");
    jb_obj_close(out);
    jb_arr_close(out);
    if (is_error) jb_kv_bool(out, "isError", true);
    jb_obj_close(out);
    jb_obj_close(out);
}

/* ---------------- helper resolvers ---------------- */
static bool ci_match(const char *hay, const char *needle) {
    size_t i, j, nl;
    if (!needle || !needle[0]) return true;
    if (!hay) return false;
    nl = strlen(needle);
    for (i = 0; hay[i]; i++) {
        for (j = 0; j < nl && hay[i + j]; j++)
            if (tolower((unsigned char)hay[i + j]) != tolower((unsigned char)needle[j])) break;
        if (j == nl) return true;
    }
    return false;
}

static bool parse_target_addr(const ScalpelState *sc, const JsonVal *args,
                              const char *va_key, const char *off_key, const char *sym_key,
                              uint64_t *out_va, size_t *out_off) {
    uint64_t va = 0;
    size_t off = 0;
    if (!sc || !sc->bin.data) return false;
    if (va_key && json_get_addr(args, va_key, &va)) {
        if (binary_va_to_off(&sc->bin, va, &off)) {
            if (out_va) *out_va = va;
            if (out_off) *out_off = off;
            return true;
        }
        /* fallback: if caller passed a raw offset in va */
        if (va < sc->bin.len) {
            off = (size_t)va;
            if (!binary_off_to_va(&sc->bin, off, &va)) va = (uint64_t)off;
            if (out_va) *out_va = va;
            if (out_off) *out_off = off;
            return true;
        }
        return false;
    }
    if (off_key && json_get_addr(args, off_key, &va)) {
        if (va >= sc->bin.len) return false;
        off = (size_t)va;
        if (!binary_off_to_va(&sc->bin, off, &va)) va = (uint64_t)off;
        if (out_va) *out_va = va;
        if (out_off) *out_off = off;
        return true;
    }
    if (sym_key) {
        const char *name = json_get_str(args, sym_key, NULL);
        int i;
        if (name && name[0]) {
            /* try hex/dec inside symbol field too */
            if (name[0] == '0' && (name[1] == 'x' || name[1] == 'X')) {
                char *end = NULL;
                unsigned long long v = strtoull(name, &end, 16);
                if (end && *end == '\0' && binary_va_to_off(&sc->bin, (uint64_t)v, &off)) {
                    if (out_va) *out_va = (uint64_t)v;
                    if (out_off) *out_off = off;
                    return true;
                }
            }
            for (i = 0; i < sc->collab.nrenames; i++) {
                if (!strcmp(sc->collab.renames[i].name, name) &&
                    binary_va_to_off(&sc->bin, sc->collab.renames[i].va, &off)) {
                    if (out_va) *out_va = sc->collab.renames[i].va;
                    if (out_off) *out_off = off;
                    return true;
                }
            }
            for (i = 0; i < sc->nfuncs; i++) {
                if (!strcmp(sc->funcs[i].name, name)) {
                    if (out_va) *out_va = sc->funcs[i].addr;
                    if (out_off) *out_off = sc->funcs[i].off;
                    return true;
                }
            }
            for (i = 0; i < sc->bin.nsym; i++) {
                if (!strcmp(sc->bin.syms[i].name, name) && sc->bin.syms[i].addr &&
                    binary_va_to_off(&sc->bin, sc->bin.syms[i].addr, &off)) {
                    if (out_va) *out_va = sc->bin.syms[i].addr;
                    if (out_off) *out_off = off;
                    return true;
                }
            }
        }
    }
    return false;
}

static int parse_task_status_str(const char *s, int def) {
    if (!s || !s[0]) return def;
    if (!strcmp(s, "open")) return TASK_OPEN;
    if (!strcmp(s, "claimed")) return TASK_CLAIMED;
    if (!strcmp(s, "in_progress") || !strcmp(s, "working")) return TASK_IN_PROGRESS;
    if (!strcmp(s, "review")) return TASK_REVIEW;
    if (!strcmp(s, "done") || !strcmp(s, "completed")) return TASK_DONE;
    if (!strcmp(s, "blocked")) return TASK_BLOCKED;
    return def;
}

static int parse_finding_status_str(const char *s, int def) {
    if (!s || !s[0]) return def;
    if (!strcmp(s, "hypothesis")) return FINDING_HYPOTHESIS;
    if (!strcmp(s, "verified") || !strcmp(s, "verify")) return FINDING_VERIFIED;
    if (!strcmp(s, "disputed") || !strcmp(s, "dispute")) return FINDING_DISPUTED;
    if (!strcmp(s, "rejected") || !strcmp(s, "reject")) return FINDING_REJECTED;
    return def;
}

static int parse_severity_str(const char *s, int def) {
    if (!s || !s[0]) return def;
    if (!strcmp(s, "critical") || !strcmp(s, "crit")) return 4;
    if (!strcmp(s, "high")) return 3;
    if (!strcmp(s, "medium") || !strcmp(s, "med")) return 2;
    if (!strcmp(s, "low")) return 1;
    if (!strcmp(s, "info")) return 0;
    return def;
}

static int parse_agent_status_str(const char *s, int def) {
    if (!s || !s[0]) return def;
    if (!strcmp(s, "active")) return AGENT_ACTIVE;
    if (!strcmp(s, "working")) return AGENT_WORKING;
    if (!strcmp(s, "idle")) return AGENT_IDLE;
    if (!strcmp(s, "blocked")) return AGENT_BLOCKED;
    if (!strcmp(s, "offline")) return AGENT_OFFLINE;
    return def;
}

static const char *xref_kind_name(int k) {
    switch (k) {
    case XREF_CALL: return "call";
    case XREF_JMP:  return "jmp";
    case XREF_JCC:  return "jcc";
    default:        return "data";
    }
}

/* ---------------- shared emitters for both tools and resources ---------------- */
static void emit_binary_info(const ScalpelState *sc, JsonBuf *p) {
    const BinaryFile *b = &sc->bin;
    jb_obj_open(p);
    jb_kv_bool(p, "loaded", sc->loaded);
    jb_kv_bool(p, "is_demo", sc->is_demo);
    jb_kv_str(p, "path", b->path);
    jb_kv_str(p, "sha256", sc->collab.chron.binary_sha256);
    jb_kv_str(p, "format", binary_format_name(b->format));
    jb_kv_str(p, "arch", binary_arch_name(b->arch));
    jb_kv_bool(p, "is64", b->is64);
    jb_kv_bool(p, "little_endian", b->little_endian);
    jb_kv_u64(p, "size", (uint64_t)b->len);
    jb_kv_hex64(p, "image_base", b->image_base);
    jb_kv_hex64(p, "entry", b->entry);
    jb_kv_i64(p, "sections", b->nsec);
    jb_kv_i64(p, "symbols", b->nsym);
    jb_kv_i64(p, "functions", sc->nfuncs);
    jb_kv_i64(p, "strings", sc->nstrings);
    jb_kv_i64(p, "xref_edges", sc->nxref_edges);
    jb_kv_i64(p, "instructions_indexed", sc->nidx);
    jb_kv_i64(p, "patches", sc->npatch);
    jb_kv_bool(p, "dirty", sc->dirty);
    jb_kv_dbl(p, "entropy_avg", sc->entropy.avg);
    jb_kv_dbl(p, "entropy_max", sc->entropy.max);
    if (b->pdb_path[0]) jb_kv_str(p, "pdb_path", b->pdb_path);
    if (b->build_id[0]) jb_kv_str(p, "build_id", b->build_id);
    if (b->debuglink[0]) jb_kv_str(p, "debuglink", b->debuglink);
    if (b->soname[0]) jb_kv_str(p, "soname", b->soname);
    if (b->libs[0]) jb_kv_str(p, "libs", b->libs);
    if (b->rpath[0]) jb_kv_str(p, "rpath", b->rpath);
    if (b->slices[0]) jb_kv_str(p, "slices", b->slices);
    if (b->target[0]) jb_kv_str(p, "target", b->target);
    jb_kv_u64(p, "codesig_size", b->codesig_size);
    jb_kv_str(p, "chronicle_branch", sc->collab.chron.head_branch);
    jb_kv_str(p, "chronicle_head", sc->collab.chron.head_commit);
    jb_kv_i64(p, "chronicle_commits", sc->collab.chron.ncommits);
    jb_kv_i64(p, "active_agents", sc->collab.nagents);
    jb_obj_close(p);
}

static void emit_triage(const ScalpelState *sc, JsonBuf *p) {
    IntelCtx ic;
    BinaryTriage tr;
    int i;
    scalpel_intel_ctx(sc, &ic);
    intel_triage(&ic, &tr);
    jb_obj_open(p);
    jb_kv_str(p, "verdict", tr.verdict);
    jb_kv_i64(p, "overall_risk", tr.overall_risk);
    jb_key(p, "mitigations");
    jb_obj_open(p);
    jb_kv_bool(p, "nx", tr.has_nx);
    jb_kv_bool(p, "pie_aslr", tr.has_pie);
    jb_kv_bool(p, "canary", tr.has_canary);
    jb_kv_bool(p, "relro", tr.has_relro);
    jb_kv_bool(p, "full_relro", tr.has_full_relro);
    jb_kv_bool(p, "fortify", tr.has_fortify);
    jb_kv_bool(p, "cet", tr.has_cet);
    jb_kv_bool(p, "cfg", tr.has_cfg);
    jb_kv_bool(p, "elf_exec_stack", tr.elf_exec_stack);
    jb_kv_bool(p, "entry_anomaly", tr.entry_anomaly);
    jb_kv_i64(p, "init_sections", tr.init_count);
    if (tr.pe_timestamp) jb_kv_hex64(p, "pe_timestamp", tr.pe_timestamp);
    if (tr.pe_dll_chars) jb_kv_hex64(p, "pe_dll_chars", tr.pe_dll_chars);
    if (tr.overlay_size > 0) {
        jb_kv_u64(p, "overlay_off", tr.overlay_off);
        jb_kv_u64(p, "overlay_size", tr.overlay_size);
        jb_kv_dbl(p, "overlay_entropy", tr.overlay_entropy);
    }
    if (tr.compiler_hint[0]) jb_kv_str(p, "compiler_hint", tr.compiler_hint);
    if (tr.import_hash[0]) jb_kv_str(p, "import_hash", tr.import_hash);
    if (tr.packer_hint[0]) jb_kv_str(p, "packer_hint", tr.packer_hint);
    jb_kv_bool(p, "stripped", tr.is_stripped);
    jb_kv_bool(p, "signed", tr.is_signed);
    jb_kv_bool(p, "likely_packed", tr.likely_packed);
    jb_kv_i64(p, "rwx_sections", tr.rwx_sections);
    jb_kv_i64(p, "high_entropy_sections", tr.high_entropy_sections);
    jb_kv_dbl(p, "avg_entropy", tr.avg_entropy);
    jb_kv_dbl(p, "max_entropy", tr.max_entropy);
    jb_obj_close(p);
    jb_key(p, "deobf_summary");
    jb_obj_open(p);
    jb_kv_i64(p, "strings", tr.deobf_strings);
    jb_kv_i64(p, "flattened", tr.deobf_flattened);
    jb_kv_i64(p, "hashes_resolved", tr.deobf_hashes_resolved);
    jb_kv_i64(p, "antidebug", tr.deobf_antidebug);
    jb_kv_i64(p, "junk", tr.deobf_junk);
    jb_kv_i64(p, "opaque", tr.deobf_opaque);
    jb_obj_close(p);
    jb_key(p, "suspicious_apis");
    jb_arr_open(p);
    for (i = 0; i < tr.nsusp_apis; i++) jb_str(p, tr.suspicious_apis[i]);
    jb_arr_close(p);
    jb_key(p, "top_targets");
    jb_arr_open(p);
    for (i = 0; i < tr.ntop_targets; i++) {
        char cb[128];
        intel_format_caps(tr.top_targets[i].caps, cb, sizeof cb);
        jb_obj_open(p);
        jb_kv_hex64(p, "va", tr.top_targets[i].addr);
        jb_kv_str(p, "name", tr.top_targets[i].name);
        jb_kv_i64(p, "risk_score", tr.top_targets[i].risk_score);
        jb_kv_i64(p, "complexity", tr.top_targets[i].complexity);
        jb_kv_i64(p, "callers", tr.top_targets[i].ncallers);
        jb_kv_i64(p, "callees", tr.top_targets[i].ncallees);
        jb_kv_str(p, "capabilities", cb);
        jb_obj_close(p);
    }
    jb_arr_close(p);
    jb_obj_close(p);
}

static void emit_chronicle_status(const ScalpelState *sc, JsonBuf *p) {
    const ChronRepo *r = &sc->collab.chron;
    ChronSnapshot cur;
    ChronDiffSummary diff;
    int head_i = chron_resolve_ref(r, "HEAD");
    memset(&diff, 0, sizeof diff);
    if (scalpel_chronicle_capture(sc, &cur)) {
        ChronSnapshot empty;
        chron_snapshot_init(&empty);
        chron_diff_snapshots(head_i >= 0 ? &r->commits[head_i].snap : &empty, &cur, &diff, NULL);
        chron_snapshot_free(&cur);
    }
    jb_obj_open(p);
    jb_kv_str(p, "repo_id", r->repo_id);
    jb_kv_str(p, "binary_sha256", r->binary_sha256);
    jb_kv_str(p, "head_branch", r->head_branch[0] ? r->head_branch : "(detached)");
    jb_kv_str(p, "head_commit", r->head_commit);
    jb_kv_u64(p, "lamport", r->lamport);
    jb_kv_i64(p, "commits", r->ncommits);
    jb_kv_i64(p, "branches", r->nbranches);
    jb_kv_i64(p, "tags", r->ntags);
    jb_kv_i64(p, "uncommitted_changes", diff.total_changes);
    jb_kv_i64(p, "uncommitted_patches", diff.patches_added + diff.patches_modified + diff.patches_removed);
    jb_kv_i64(p, "uncommitted_renames", diff.renames_added + diff.renames_modified + diff.renames_removed);
    jb_kv_i64(p, "uncommitted_comments", diff.comments_added + diff.comments_modified + diff.comments_removed);
    jb_kv_i64(p, "uncommitted_findings", diff.findings_added + diff.findings_modified + diff.findings_removed);
    jb_obj_close(p);
}

static void emit_collab_state(ScalpelState *sc, JsonBuf *p) {
    CollabHub *h = &sc->collab;
    int i;
    collab_prune_locks(h);
    jb_obj_open(p);
    jb_kv_u64(p, "rev", h->rev);
    jb_kv_str(p, "session_path", h->session_path);
    jb_kv_bool(p, "gui_attached", h->gui_attached);
    jb_kv_hex64(p, "gui_cursor_va", h->gui_cursor_va);
    jb_key(p, "chronicle"); emit_chronicle_status(sc, p);
    jb_key(p, "agents"); jb_arr_open(p);
    for (i = 0; i < h->nagents; i++) {
        jb_obj_open(p);
        jb_kv_str(p, "id", h->agents[i].id);
        jb_kv_str(p, "name", h->agents[i].name);
        jb_kv_str(p, "role", h->agents[i].role);
        jb_kv_str(p, "status", collab_agent_status_name(h->agents[i].status));
        jb_kv_hex64(p, "focus_va", h->agents[i].focus_va);
        jb_kv_i64(p, "current_task_id", h->agents[i].current_task_id);
        jb_kv_i64(p, "actions", h->agents[i].actions);
        jb_obj_close(p);
    }
    jb_arr_close(p);
    jb_key(p, "locks"); jb_arr_open(p);
    for (i = 0; i < h->nlocks; i++) {
        jb_obj_open(p);
        jb_kv_i64(p, "id", h->locks[i].id);
        jb_kv_str(p, "agent_id", h->locks[i].agent_id);
        jb_kv_hex64(p, "start_va", h->locks[i].start_va);
        jb_kv_hex64(p, "end_va", h->locks[i].end_va);
        jb_kv_str(p, "reason", h->locks[i].reason);
        jb_obj_close(p);
    }
    jb_arr_close(p);
    jb_kv_i64(p, "tasks_count", h->ntasks);
    jb_kv_i64(p, "findings_count", h->nfindings);
    jb_kv_i64(p, "renames_count", h->nrenames);
    jb_kv_i64(p, "comments_count", h->ncomments);
    jb_kv_i64(p, "messages_count", h->nmsgs);
    jb_obj_close(p);
}

/* ---------------- tools/list schema catalog ---------------- */
typedef struct {
    const char *name;
    const char *desc;
    const char *schema;
} ToolSpec;

static const ToolSpec TOOLS[] = {
    { "binary_info", "Get full binary metadata, architecture, entry, sections/functions/strings counts, entropy, and Chronicle HEAD status.",
      "{\"type\":\"object\",\"properties\":{}}" },
    { "open_binary", "Load a binary file from disk (or \"demo\" for built-in synthetic ELF64) and run full analysis.",
      "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\",\"description\":\"File path or 'demo'\"}},\"required\":[\"path\"]}" },
    { "triage_report", "Run automated security & RE triage: mitigations (NX/PIE/stripped/signed/packed), suspicious APIs, deobf counts, and top priority functions ranked by risk.",
      "{\"type\":\"object\",\"properties\":{}}" },
    { "list_sections", "List all binary sections with VA, file offset, sizes, RWX flags, and per-section Shannon entropy.",
      "{\"type\":\"object\",\"properties\":{}}" },
    { "list_symbols", "List binary symbols (including imports/exports and custom renames) with optional substring filter and pagination.",
      "{\"type\":\"object\",\"properties\":{\"filter\":{\"type\":\"string\"},\"offset\":{\"type\":\"integer\"},\"limit\":{\"type\":\"integer\"}}}" },
    { "list_functions", "List discovered functions with custom names, prototypes, sizes, xref counts, filter, and pagination.",
      "{\"type\":\"object\",\"properties\":{\"filter\":{\"type\":\"string\"},\"offset\":{\"type\":\"integer\"},\"limit\":{\"type\":\"integer\"}}}" },
    { "list_strings", "List ASCII and UTF-16LE strings with VA, offset, encoding, xref count, filter, and pagination.",
      "{\"type\":\"object\",\"properties\":{\"filter\":{\"type\":\"string\"},\"offset\":{\"type\":\"integer\"},\"limit\":{\"type\":\"integer\"}}}" },
    { "disassemble", "Disassemble N instructions at a VA, file offset, or symbol/function name, annotated with symbols, string previews, comments, and deobf tags.",
      "{\"type\":\"object\",\"properties\":{\"va\":{\"type\":\"string\"},\"offset\":{\"type\":\"integer\"},\"symbol\":{\"type\":\"string\"},\"count\":{\"type\":\"integer\"}}}" },
    { "read_bytes", "Read raw bytes (hex + ASCII + decoded u8/u16/u32/u64/f32/f64) at a VA or file offset.",
      "{\"type\":\"object\",\"properties\":{\"va\":{\"type\":\"string\"},\"offset\":{\"type\":\"integer\"},\"length\":{\"type\":\"integer\"}}}" },
    { "search_bytes", "Search binary for text, exact hex bytes, or masked hex wildcard patterns (e.g. '48 8b ?? 00 ?? e8').",
      "{\"type\":\"object\",\"properties\":{\"pattern\":{\"type\":\"string\"},\"mode\":{\"type\":\"string\",\"enum\":[\"text\",\"hex\"]},\"max_results\":{\"type\":\"integer\"}},\"required\":[\"pattern\"]}" },
    { "get_xrefs", "Get full directed cross-references: incoming xrefs to a VA/span and/or outgoing xrefs from a function.",
      "{\"type\":\"object\",\"properties\":{\"va\":{\"type\":\"string\"},\"symbol\":{\"type\":\"string\"},\"span\":{\"type\":\"integer\"},\"direction\":{\"type\":\"string\",\"enum\":[\"to\",\"from\",\"both\"]}}}" },
    { "get_cfg", "Build and return the control-flow graph (basic blocks, edges, terminators, instructions) for a function.",
      "{\"type\":\"object\",\"properties\":{\"va\":{\"type\":\"string\"},\"symbol\":{\"type\":\"string\"}}}" },
    { "get_call_graph", "Extract N-hop caller/callee call graph neighborhood around a function.",
      "{\"type\":\"object\",\"properties\":{\"va\":{\"type\":\"string\"},\"symbol\":{\"type\":\"string\"},\"depth\":{\"type\":\"integer\"},\"include_callers\":{\"type\":\"boolean\"}}}" },
    { "decompile_function", "Decompile a function (x86-64 or ARM64) into structured C-like pseudocode plus full function intelligence profile (complexity, loops, callers, callees, strings, capability tags, risk score).",
      "{\"type\":\"object\",\"properties\":{\"va\":{\"type\":\"string\"},\"symbol\":{\"type\":\"string\"}}}" },
    { "run_deobfuscation", "Run or re-run the full deobfuscation pass (stack strings, XOR stubs/runs, CF flattening, API hashes, junk/opaque/anti-debug).",
      "{\"type\":\"object\",\"properties\":{}}" },
    { "get_deobf_findings", "Retrieve deobfuscation results filtered by kind ('all','strings','flattened','hashes','annotations').",
      "{\"type\":\"object\",\"properties\":{\"kind\":{\"type\":\"string\"},\"limit\":{\"type\":\"integer\"}}}" },
    { "resolve_api_hash", "Compute ROR13/CRC32/djb2/FNV-1a hashes for an API name, or resolve a 32-bit hash hex value against the built-in API dictionary.",
      "{\"type\":\"object\",\"properties\":{\"name\":{\"type\":\"string\"},\"hash\":{\"type\":\"string\"}}}" },
    { "patch_bytes", "Patch bytes in the binary overlay at VA or offset (checks multi-agent locks when agent_id is given; records undo).",
      "{\"type\":\"object\",\"properties\":{\"va\":{\"type\":\"string\"},\"offset\":{\"type\":\"integer\"},\"hex\":{\"type\":\"string\"},\"agent_id\":{\"type\":\"string\"}},\"required\":[\"hex\"]}" },
    { "patch_manage", "Manage binary patches: list active patches, undo last patch, revert all patches, or save to disk.",
      "{\"type\":\"object\",\"properties\":{\"action\":{\"type\":\"string\",\"enum\":[\"list\",\"undo\",\"revert\",\"save\"]}},\"required\":[\"action\"]}" },
    { "rename_symbol", "Rename a function or address across the workspace, disassembly, graph, pseudocode, and Chronicle.",
      "{\"type\":\"object\",\"properties\":{\"va\":{\"type\":\"string\"},\"name\":{\"type\":\"string\"},\"author\":{\"type\":\"string\"}},\"required\":[\"va\",\"name\"]}" },
    { "set_comment", "Set or clear (empty text) an inline comment at a VA.",
      "{\"type\":\"object\",\"properties\":{\"va\":{\"type\":\"string\"},\"text\":{\"type\":\"string\"},\"author\":{\"type\":\"string\"}},\"required\":[\"va\",\"text\"]}" },
    { "set_prototype", "Set a C function prototype/signature at a function VA.",
      "{\"type\":\"object\",\"properties\":{\"va\":{\"type\":\"string\"},\"signature\":{\"type\":\"string\"},\"author\":{\"type\":\"string\"}},\"required\":[\"va\",\"signature\"]}" },
    { "manage_bookmarks", "List, add, or remove bookmarks.",
      "{\"type\":\"object\",\"properties\":{\"action\":{\"type\":\"string\",\"enum\":[\"list\",\"toggle\"]},\"va\":{\"type\":\"string\"},\"offset\":{\"type\":\"integer\"}},\"required\":[\"action\"]}" },
    { "get_annotations", "Return all collaborative renames, comments, prototypes, bookmarks, and findings.",
      "{\"type\":\"object\",\"properties\":{}}" },
    { "agent_register", "Register or update an AI agent in the collaborative swarm (id, name, role, capabilities, focus_va).",
      "{\"type\":\"object\",\"properties\":{\"agent_id\":{\"type\":\"string\"},\"name\":{\"type\":\"string\"},\"role\":{\"type\":\"string\"},\"capabilities\":{\"type\":\"string\"},\"focus_va\":{\"type\":\"string\"}},\"required\":[\"agent_id\"]}" },
    { "agent_list", "List all registered agents, their roles, statuses, live focus VAs, current tasks, and active region locks.",
      "{\"type\":\"object\",\"properties\":{}}" },
    { "agent_heartbeat", "Update an agent's live status, focus VA, and current task; returns unread message count and open task count.",
      "{\"type\":\"object\",\"properties\":{\"agent_id\":{\"type\":\"string\"},\"status\":{\"type\":\"string\"},\"focus_va\":{\"type\":\"string\"},\"task_id\":{\"type\":\"integer\"},\"since_seq\":{\"type\":\"integer\"}},\"required\":[\"agent_id\"]}" },
    { "task_create", "Create a new collaborative reverse-engineering task on the shared task board.",
      "{\"type\":\"object\",\"properties\":{\"title\":{\"type\":\"string\"},\"description\":{\"type\":\"string\"},\"target_va\":{\"type\":\"string\"},\"priority\":{\"type\":\"integer\"},\"depends_on\":{\"type\":\"integer\"},\"created_by\":{\"type\":\"string\"},\"assign_to\":{\"type\":\"string\"}},\"required\":[\"title\"]}" },
    { "task_auto_plan", "Automatically generate a prioritized multi-agent analysis plan on the task board from binary triage & deobfuscation.",
      "{\"type\":\"object\",\"properties\":{\"author\":{\"type\":\"string\"}}}" },
    { "task_list", "List collaborative tasks, optionally filtered by status or assignee.",
      "{\"type\":\"object\",\"properties\":{\"status\":{\"type\":\"string\"},\"assignee\":{\"type\":\"string\"}}}" },
    { "task_claim", "Atomically claim an open task for an agent (checks dependencies and optionally locks target_va).",
      "{\"type\":\"object\",\"properties\":{\"task_id\":{\"type\":\"integer\"},\"agent_id\":{\"type\":\"string\"},\"auto_lock\":{\"type\":\"boolean\"}},\"required\":[\"task_id\",\"agent_id\"]}" },
    { "task_update", "Update task status ('in_progress','review','done','blocked'), record result summary, or hand off to another agent.",
      "{\"type\":\"object\",\"properties\":{\"task_id\":{\"type\":\"integer\"},\"agent_id\":{\"type\":\"string\"},\"status\":{\"type\":\"string\"},\"result\":{\"type\":\"string\"},\"handoff_to\":{\"type\":\"string\"}},\"required\":[\"task_id\"]}" },
    { "claim_lock", "Acquire, renew, or release a lease lock on a VA range to prevent conflicts between concurrent agents.",
      "{\"type\":\"object\",\"properties\":{\"action\":{\"type\":\"string\",\"enum\":[\"acquire\",\"release\"]},\"agent_id\":{\"type\":\"string\"},\"start_va\":{\"type\":\"string\"},\"end_va\":{\"type\":\"string\"},\"lock_id\":{\"type\":\"integer\"},\"reason\":{\"type\":\"string\"},\"lease_sec\":{\"type\":\"integer\"}},\"required\":[\"action\",\"agent_id\"]}" },
    { "finding_add", "Submit a structured reverse-engineering finding or hypothesis (category, severity, confidence, evidence VA).",
      "{\"type\":\"object\",\"properties\":{\"va\":{\"type\":\"string\"},\"len\":{\"type\":\"integer\"},\"category\":{\"type\":\"string\"},\"severity\":{\"type\":\"string\"},\"confidence\":{\"type\":\"integer\"},\"title\":{\"type\":\"string\"},\"detail\":{\"type\":\"string\"},\"author\":{\"type\":\"string\"}},\"required\":[\"title\"]}" },
    { "finding_review", "Peer-review another agent's finding: verify, dispute, or reject with reviewer notes and updated confidence.",
      "{\"type\":\"object\",\"properties\":{\"finding_id\":{\"type\":\"integer\"},\"reviewer\":{\"type\":\"string\"},\"status\":{\"type\":\"string\",\"enum\":[\"verified\",\"disputed\",\"rejected\",\"hypothesis\"]},\"confidence\":{\"type\":\"integer\"},\"note\":{\"type\":\"string\"}},\"required\":[\"finding_id\",\"reviewer\",\"status\"]}" },
    { "finding_list", "List submitted findings filtered optionally by status, category, or author.",
      "{\"type\":\"object\",\"properties\":{\"status\":{\"type\":\"string\"},\"category\":{\"type\":\"string\"},\"author\":{\"type\":\"string\"}}}" },
    { "message_send", "Send a message to another agent (agent_id), role ('@deobf'), or broadcast ('*') on the shared agent bus.",
      "{\"type\":\"object\",\"properties\":{\"from\":{\"type\":\"string\"},\"to\":{\"type\":\"string\"},\"topic\":{\"type\":\"string\"},\"ref_va\":{\"type\":\"string\"},\"body\":{\"type\":\"string\"}},\"required\":[\"from\",\"body\"]}" },
    { "message_read", "Read messages on the shared agent bus since a sequence number, optionally filtered for a specific agent/role/topic.",
      "{\"type\":\"object\",\"properties\":{\"since_seq\":{\"type\":\"integer\"},\"for_agent\":{\"type\":\"string\"},\"role\":{\"type\":\"string\"},\"topic\":{\"type\":\"string\"},\"limit\":{\"type\":\"integer\"}}}" },
    { "export_report", "Generate a comprehensive Markdown reverse-engineering report synthesizing binary triage, deobf, Chronicle history, annotations, verified findings, and agent work.",
      "{\"type\":\"object\",\"properties\":{\"write_path\":{\"type\":\"string\"}}}" },
    { "chronicle_status", "Get Chronicle spacetime VCS status: repo ID, binary SHA-256, active timeline branch, HEAD commit, Lamport clock, and uncommitted working-tree changes.",
      "{\"type\":\"object\",\"properties\":{}}" },
    { "chronicle_commit", "Commit current binary patches, renames, comments, prototypes, bookmarks, findings, and tasks into an immutable SHA-256 content-addressed Chronicle commit.",
      "{\"type\":\"object\",\"properties\":{\"message\":{\"type\":\"string\"},\"author\":{\"type\":\"string\"},\"role\":{\"type\":\"string\"}},\"required\":[\"message\"]}" },
    { "chronicle_log", "Walk the Chronicle causal commit DAG from a branch, tag, or commit ID (default HEAD).",
      "{\"type\":\"object\",\"properties\":{\"ref\":{\"type\":\"string\"},\"limit\":{\"type\":\"integer\"}}}" },
    { "chronicle_branch", "Manage Chronicle timelines (branches): list, create (fork a speculative timeline), or delete.",
      "{\"type\":\"object\",\"properties\":{\"action\":{\"type\":\"string\",\"enum\":[\"list\",\"create\",\"delete\"]},\"name\":{\"type\":\"string\"},\"from_ref\":{\"type\":\"string\"},\"owner\":{\"type\":\"string\"},\"desc\":{\"type\":\"string\"}},\"required\":[\"action\"]}" },
    { "chronicle_checkout", "Time-travel checkout to any Chronicle branch, tag, or commit ID: atomically restores binary patches, annotations, findings, and tasks to that point in spacetime.",
      "{\"type\":\"object\",\"properties\":{\"ref\":{\"type\":\"string\"}},\"required\":[\"ref\"]}" },
    { "chronicle_diff", "Compute semantic RE diff between two Chronicle refs (or working tree vs HEAD when 'to' is omitted).",
      "{\"type\":\"object\",\"properties\":{\"from\":{\"type\":\"string\"},\"to\":{\"type\":\"string\"}}}" },
    { "chronicle_merge", "Perform a true 3-way semantic merge (via LCA) of another Chronicle timeline into HEAD with conflict detection/resolution ('strict','ours','theirs').",
      "{\"type\":\"object\",\"properties\":{\"source\":{\"type\":\"string\"},\"strategy\":{\"type\":\"string\",\"enum\":[\"strict\",\"ours\",\"theirs\"]},\"author\":{\"type\":\"string\"},\"role\":{\"type\":\"string\"},\"message\":{\"type\":\"string\"}},\"required\":[\"source\"]}" },
    { "chronicle_tag", "List or create immutable Chronicle milestone tags pointing to a commit.",
      "{\"type\":\"object\",\"properties\":{\"action\":{\"type\":\"string\",\"enum\":[\"list\",\"create\"]},\"name\":{\"type\":\"string\"},\"target_ref\":{\"type\":\"string\"},\"author\":{\"type\":\"string\"},\"note\":{\"type\":\"string\"}},\"required\":[\"action\"]}" },
    { "chronicle_export_bundle", "Export the Chronicle repository DAG as a portable self-contained bundle JSON (or write to file_path) to share across space and time.",
      "{\"type\":\"object\",\"properties\":{\"file_path\":{\"type\":\"string\"}}}" },
    { "chronicle_import_bundle", "Import a Chronicle bundle (from bundle_json object or file_path) from another agent/machine/session, verifying binary SHA-256 and preserving diverged timelines.",
      "{\"type\":\"object\",\"properties\":{\"file_path\":{\"type\":\"string\"},\"bundle\":{\"type\":\"object\"},\"peer_name\":{\"type\":\"string\"},\"force_binary\":{\"type\":\"boolean\"}}}" },
    { "gui_control", "Inspect live GUI state ('status') or drive the running Scalpel GUI ('goto','page','toast','select','toggle_entropy','toggle_console','toggle_patch','theme').",
      "{\"type\":\"object\",\"properties\":{\"action\":{\"type\":\"string\",\"enum\":[\"status\",\"goto\",\"page\",\"toast\",\"select\",\"toggle_entropy\",\"toggle_console\",\"toggle_patch\",\"theme\"]},\"va\":{\"type\":\"string\"},\"len\":{\"type\":\"integer\"},\"page\":{\"type\":\"string\"},\"text\":{\"type\":\"string\"},\"author\":{\"type\":\"string\"}},\"required\":[\"action\"]}" },
    { "emu_run_function", "Run the sandboxed first-party x86-64/ARM64 dynamic micro-emulator at a function VA (or symbol) with optional concrete seed_text/args to capture API/syscall traces, runtime-decrypted strings/buffers, indirect targets, unpack byte diffs, and coverage.",
      "{\"type\":\"object\",\"properties\":{\"va\":{\"type\":\"string\"},\"symbol\":{\"type\":\"string\"},\"max_steps\":{\"type\":\"integer\"},\"seed_text\":{\"type\":\"string\"},\"arg0\":{\"type\":\"string\"},\"arg1\":{\"type\":\"string\"},\"arg2\":{\"type\":\"string\"},\"arg3\":{\"type\":\"string\"}}}" },
    { "swarm_run", "Run or inspect the built-in 8-phase autonomous RE swarm (Scout, Hunter [keys/B64/crypto/locks/IOCs/carving/xref-link], Deobf, Correlator, Reverser, Emulator, Synthesizer, Auditor) and return structured discovery counts, chains & summary.",
      "{\"type\":\"object\",\"properties\":{\"restart\":{\"type\":\"boolean\"},\"run_to_completion\":{\"type\":\"boolean\"}}}" },
    { "find_call_paths", "Find shortest call/tail-jump path from a starting function/VA (defaults to binary entry) to any target VA or symbol using BFS.",
      "{\"type\":\"object\",\"properties\":{\"from_va\":{\"type\":\"string\"},\"from_symbol\":{\"type\":\"string\"},\"to_va\":{\"type\":\"string\"},\"to_symbol\":{\"type\":\"string\"},\"max_depth\":{\"type\":\"integer\"}}}" },
    { "analyze_secrets_and_iocs", "On-demand deep scan for hardcoded keys, cloud tokens, JWTs, credentials, URLs, IPs, webhooks, named pipes, persistence paths, emails, wallets, and Base64-obfuscated secrets with xref-linked referencing functions.",
      "{\"type\":\"object\",\"properties\":{\"include_deobf\":{\"type\":\"boolean\"},\"limit\":{\"type\":\"integer\"}}}" },
    { "decode_data", "Decode Base64/Base64URL, hex, URL percent-encoding, single/multi-byte XOR, or ADD/SUB shifted data from binary bytes (va/offset + length) or literal text, and classify decoded secrets/IOCs automatically.",
      "{\"type\":\"object\",\"properties\":{\"encoding\":{\"type\":\"string\",\"enum\":[\"base64\",\"hex\",\"url\",\"xor\",\"add\"]},\"data\":{\"type\":\"string\"},\"va\":{\"type\":\"string\"},\"offset\":{\"type\":\"integer\"},\"length\":{\"type\":\"integer\"},\"key_hex\":{\"type\":\"string\"}},\"required\":[\"encoding\"]}" },
    { "find_vuln_sinks", "Scan all discovered functions for unsafe buffer sinks, command execution, injection/memory APIs, and auth/license comparison gates, with shortest entry-point reachability call paths.",
      "{\"type\":\"object\",\"properties\":{\"reachable_only\":{\"type\":\"boolean\"},\"limit\":{\"type\":\"integer\"}}}" },
    { "get_workflow_report", "Return a synthesized executive RE workflow report: runtime fingerprint, risk score, extended mitigations, attack/behavior chains, verified findings, top targets, and prioritized next analysis steps.",
      "{\"type\":\"object\",\"properties\":{\"run_swarm_if_idle\":{\"type\":\"boolean\"}}}" },
    { "emu_unpack_diff", "Emulate a decoder/unpacker stub in the sandbox and return exact image-memory byte patches (va, off, orig, val). Optionally fork a Chronicle branch and apply those patches safely without altering main.",
      "{\"type\":\"object\",\"properties\":{\"va\":{\"type\":\"string\"},\"symbol\":{\"type\":\"string\"},\"max_steps\":{\"type\":\"integer\"},\"seed_text\":{\"type\":\"string\"},\"apply_on_branch\":{\"type\":\"string\"}}}" },
    { "inspect_function_deep", "One-shot deep function dossier: intelligence profile, callers, callees, strings, inline comments, deobf hits, findings, entry call path, structured C pseudocode, and optional sandbox emulation trace.",
      "{\"type\":\"object\",\"properties\":{\"va\":{\"type\":\"string\"},\"symbol\":{\"type\":\"string\"},\"emulate\":{\"type\":\"boolean\"},\"seed_text\":{\"type\":\"string\"}}}" },
    { "find_magic_constants", "Scan code and data (LE+BE) for well-known crypto, hash, VM, protocol, and debug magic constants (TEA, SHA-1/256, MD5, FNV-1a, CRC32, ChaCha20, Murmur3, xxHash, VMXh) with enclosing function VAs.",
      "{\"type\":\"object\",\"properties\":{\"limit\":{\"type\":\"integer\"}}}" },
    { "diff_binary_regions", "Byte-by-byte comparison of two binary VA/offset regions (length bytes) with diff offsets, Shannon entropy, XOR-key recovery hint, and printable previews.",
      "{\"type\":\"object\",\"properties\":{\"va_a\":{\"type\":\"string\"},\"off_a\":{\"type\":\"integer\"},\"va_b\":{\"type\":\"string\"},\"off_b\":{\"type\":\"integer\"},\"length\":{\"type\":\"integer\"}},\"required\":[\"length\"]}" },
    { "trace_data_xrefs_recursive", "Recursively trace a string, key, config blob, or global VA through incoming data xrefs and transitive caller functions up to max_depth hops.",
      "{\"type\":\"object\",\"properties\":{\"va\":{\"type\":\"string\"},\"span\":{\"type\":\"integer\"},\"max_depth\":{\"type\":\"integer\"},\"limit\":{\"type\":\"integer\"}},\"required\":[\"va\"]}" },
    { "batch_annotate", "Apply multiple renames, comments, prototypes, and/or findings atomically in one call (respecting locks) with optional Chronicle commit.",
      "{\"type\":\"object\",\"properties\":{\"author\":{\"type\":\"string\"},\"commit_message\":{\"type\":\"string\"},\"renames\":{\"type\":\"array\"},\"comments\":{\"type\":\"array\"},\"protos\":{\"type\":\"array\"},\"findings\":{\"type\":\"array\"}}}" },
    { "auto_analyze_overlay", "Inspect trailing appended overlay bytes past the last mapped binary section: offset, size, Shannon entropy, embedded magic signatures, and hex/ASCII preview.",
      "{\"type\":\"object\",\"properties\":{}}" }
};

/* ---------------- tool dispatcher ---------------- */
static void handle_tool_call(ScalpelState *sc, const JsonVal *id, const JsonVal *params, JsonBuf *out) {
    const char *name = json_get_str(params, "name", "");
    const JsonVal *args = json_obj_get(params, "arguments");
    JsonBuf p;
    bool mutated = false;
    bool is_err = false;
    int i;

    if (sc->collab.session_path[0]) {
        if (collab_session_sync(&sc->collab)) scalpel_sync_func_names(sc);
    }

    jb_init(&p);

    if (!strcmp(name, "binary_info")) {
        emit_binary_info(sc, &p);
    } else if (!strcmp(name, "open_binary")) {
        const char *path = json_get_str(args, "path", "");
        bool ok = !strcmp(path, "demo") ? scalpel_load_demo(sc) : scalpel_open_path(sc, path);
        if (!ok) { is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", "failed to open binary"); jb_obj_close(&p); }
        else { emit_binary_info(sc, &p); mutated = true; }
    } else if (!strcmp(name, "triage_report")) {
        emit_triage(sc, &p);
    } else if (!strcmp(name, "list_sections")) {
        jb_obj_open(&p);
        jb_key(&p, "sections"); jb_arr_open(&p);
        for (i = 0; i < sc->bin.nsec; i++) {
            const BinSection *s = &sc->bin.secs[i];
            double se = 0.0;
            char fl[8]; int fi = 0;
            if (s->flags & BIN_SEC_READ) fl[fi++] = 'R';
            if (s->flags & BIN_SEC_WRITE) fl[fi++] = 'W';
            if (s->flags & BIN_SEC_EXEC) fl[fi++] = 'X';
            fl[fi] = '\0';
            if (s->file_size > 0 && s->file_off < sc->bin.len) {
                size_t l = (size_t)s->file_size;
                if (l > sc->bin.len - (size_t)s->file_off) l = sc->bin.len - (size_t)s->file_off;
                se = shannon_entropy(sc->bin.data + s->file_off, l);
            }
            jb_obj_open(&p);
            jb_kv_str(&p, "name", s->name);
            jb_kv_hex64(&p, "va", s->vaddr);
            jb_kv_u64(&p, "file_off", s->file_off);
            jb_kv_u64(&p, "file_size", s->file_size);
            jb_kv_u64(&p, "mem_size", s->mem_size);
            jb_kv_str(&p, "flags", fl);
            jb_kv_dbl(&p, "entropy", se);
            jb_obj_close(&p);
        }
        jb_arr_close(&p);
        jb_obj_close(&p);
    } else if (!strcmp(name, "list_symbols")) {
        const char *filt = json_get_str(args, "filter", "");
        int off = (int)json_get_i64(args, "offset", 0);
        int lim = (int)json_get_i64(args, "limit", 100);
        int seen = 0, emitted = 0;
        if (off < 0) off = 0;
        if (lim <= 0 || lim > 500) lim = 100;
        jb_obj_open(&p);
        jb_key(&p, "symbols"); jb_arr_open(&p);
        for (i = 0; i < sc->bin.nsym; i++) {
            const BinSymbol *sym = &sc->bin.syms[i];
            const char *rn = sym->addr ? collab_get_rename(&sc->collab, sym->addr) : NULL;
            const char *dn = (rn && rn[0]) ? rn : sym->name;
            if (!ci_match(dn, filt) && !ci_match(sym->name, filt)) continue;
            if (seen++ < off) continue;
            if (emitted >= lim) continue;
            jb_obj_open(&p);
            jb_kv_hex64(&p, "va", sym->addr);
            jb_kv_str(&p, "name", dn);
            if (rn && rn[0]) jb_kv_str(&p, "orig_name", sym->name);
            jb_kv_u64(&p, "size", sym->size);
            jb_kv_str(&p, "type", sym->type == 2 ? "FUNC" : sym->type == 1 ? "OBJ" : "OTHER");
            jb_kv_bool(&p, "defined", sym->defined);
            jb_obj_close(&p);
            emitted++;
        }
        jb_arr_close(&p);
        jb_kv_i64(&p, "total_matched", seen);
        jb_obj_close(&p);
    } else if (!strcmp(name, "list_functions")) {
        const char *filt = json_get_str(args, "filter", "");
        int off = (int)json_get_i64(args, "offset", 0);
        int lim = (int)json_get_i64(args, "limit", 100);
        int seen = 0, emitted = 0;
        if (off < 0) off = 0;
        if (lim <= 0 || lim > 500) lim = 100;
        jb_obj_open(&p);
        jb_key(&p, "functions"); jb_arr_open(&p);
        for (i = 0; i < sc->nfuncs; i++) {
            const BinFunction *fn = &sc->funcs[i];
            const char *pr;
            if (!ci_match(fn->name, filt)) continue;
            if (seen++ < off) continue;
            if (emitted >= lim) continue;
            pr = collab_get_proto(&sc->collab, fn->addr);
            jb_obj_open(&p);
            jb_kv_hex64(&p, "va", fn->addr);
            jb_kv_u64(&p, "off", (uint64_t)fn->off);
            jb_kv_u64(&p, "size", fn->size);
            jb_kv_str(&p, "name", fn->name);
            if (pr) jb_kv_str(&p, "prototype", pr);
            jb_kv_i64(&p, "xrefs", analysis_xref_count_for(sc->xrefs, sc->nxrefs, fn->addr));
            jb_obj_close(&p);
            emitted++;
        }
        jb_arr_close(&p);
        jb_kv_i64(&p, "total_matched", seen);
        jb_obj_close(&p);
    } else if (!strcmp(name, "list_strings")) {
        const char *filt = json_get_str(args, "filter", "");
        int off = (int)json_get_i64(args, "offset", 0);
        int lim = (int)json_get_i64(args, "limit", 100);
        int seen = 0, emitted = 0;
        if (off < 0) off = 0;
        if (lim <= 0 || lim > 500) lim = 100;
        jb_obj_open(&p);
        jb_key(&p, "strings"); jb_arr_open(&p);
        for (i = 0; i < sc->nstrings; i++) {
            const BinString *s = &sc->strings[i];
            if (!ci_match(s->text, filt)) continue;
            if (seen++ < off) continue;
            if (emitted >= lim) continue;
            jb_obj_open(&p);
            jb_kv_hex64(&p, "va", s->va);
            jb_kv_u64(&p, "off", (uint64_t)s->off);
            jb_kv_i64(&p, "len", s->len);
            jb_kv_str(&p, "encoding", s->enc == BIN_STR_UTF16LE ? "utf16le" : "ascii");
            jb_kv_str(&p, "text", s->text);
            jb_kv_i64(&p, "xrefs", analysis_xref_count_in(sc->dxrefs, sc->ndxrefs, s->va, (uint64_t)s->len));
            jb_obj_close(&p);
            emitted++;
        }
        jb_arr_close(&p);
        jb_kv_i64(&p, "total_matched", seen);
        jb_obj_close(&p);
    } else if (!strcmp(name, "disassemble")) {
        uint64_t va = 0;
        size_t off = 0;
        int cnt = (int)json_get_i64(args, "count", 32);
        IntelCtx ic;
        if (cnt <= 0) cnt = 32;
        if (cnt > 256) cnt = 256;
        if (!parse_target_addr(sc, args, "va", "offset", "symbol", &va, &off)) {
            va = sc->bin.entry;
            if (!va || !binary_va_to_off(&sc->bin, va, &off)) { off = sc->cursor; binary_off_to_va(&sc->bin, off, &va); }
        }
        scalpel_intel_ctx(sc, &ic);
        jb_obj_open(&p);
        jb_kv_hex64(&p, "start_va", va);
        jb_kv_u64(&p, "start_off", (uint64_t)off);
        jb_key(&p, "instructions"); jb_arr_open(&p);
        for (i = 0; i < cnt && off < sc->bin.len; i++) {
            Insn ins;
            int step = disasm_at(&sc->bin, off, va, &ins), k;
            char hex[64], cmt[192], tname[96];
            const char *cm;
            if (step < 1) step = 1;
            hex[0] = '\0';
            for (k = 0; k < step && k < 16 && off + (size_t)k < sc->bin.len; k++)
                snprintf(hex + strlen(hex), sizeof hex - strlen(hex), "%s%02x", k ? " " : "", sc->bin.data[off + (size_t)k]);
            jb_obj_open(&p);
            jb_kv_hex64(&p, "va", va);
            jb_kv_u64(&p, "off", (uint64_t)off);
            jb_kv_str(&p, "bytes", hex);
            jb_kv_str(&p, "text", ins.text);
            if (ins.is_branch && ins.has_target) {
                intel_resolve_name(&ic, ins.target, tname, sizeof tname);
                jb_kv_hex64(&p, "target_va", ins.target);
                jb_kv_str(&p, "target_name", tname);
            }
            if (ins.has_ref) {
                int si = intel_find_string_at(&ic, ins.ref);
                jb_kv_hex64(&p, "ref_va", ins.ref);
                if (si >= 0) jb_kv_str(&p, "ref_string", sc->strings[si].text);
            }
            if (scalpel_is_junk(sc, off)) jb_kv_bool(&p, "is_junk", true);
            cm = collab_get_comment(&sc->collab, va);
            if (cm && cm[0]) { snprintf(cmt, sizeof cmt, "%s", cm); jb_kv_str(&p, "comment", cmt); }
            jb_obj_close(&p);
            off += (size_t)step;
            va += (uint64_t)step;
        }
        jb_arr_close(&p);
        jb_obj_close(&p);
    } else if (!strcmp(name, "read_bytes")) {
        uint64_t va = 0;
        size_t off = 0;
        int len = (int)json_get_i64(args, "length", 64);
        if (len <= 0) len = 64;
        if (len > 4096) len = 4096;
        if (!parse_target_addr(sc, args, "va", "offset", NULL, &va, &off)) {
            off = sc->cursor; binary_off_to_va(&sc->bin, off, &va);
        }
        if (off >= sc->bin.len) {
            is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", "offset out of range"); jb_obj_close(&p);
        } else {
            size_t avail = sc->bin.len - off;
            size_t n = (size_t)len < avail ? (size_t)len : avail;
            char *hex = (char *)malloc(n * 3 + 1);
            char *asc = (char *)malloc(n + 1);
            size_t k;
            uint32_t u32 = 0; uint64_t u64 = 0;
            for (k = 0; k < n; k++) {
                uint8_t b = sc->bin.data[off + k];
                if (hex) snprintf(hex + k * 3, 4, "%02x%s", b, (k + 1 < n) ? " " : "");
                if (asc) asc[k] = (b >= 32 && b < 127) ? (char)b : '.';
            }
            if (asc) asc[n] = '\0';
            if (n >= 4) u32 = (uint32_t)sc->bin.data[off] | ((uint32_t)sc->bin.data[off+1]<<8) |
                              ((uint32_t)sc->bin.data[off+2]<<16) | ((uint32_t)sc->bin.data[off+3]<<24);
            if (n >= 8) u64 = (uint64_t)u32 | ((uint64_t)sc->bin.data[off+4]<<32) | ((uint64_t)sc->bin.data[off+5]<<40) |
                              ((uint64_t)sc->bin.data[off+6]<<48) | ((uint64_t)sc->bin.data[off+7]<<56);
            jb_obj_open(&p);
            jb_kv_hex64(&p, "va", va);
            jb_kv_u64(&p, "off", (uint64_t)off);
            jb_kv_u64(&p, "length", (uint64_t)n);
            jb_kv_str(&p, "hex", hex ? hex : "");
            jb_kv_str(&p, "ascii", asc ? asc : "");
            jb_kv_u64(&p, "u8", sc->bin.data[off]);
            if (n >= 4) jb_kv_hex64(&p, "u32_le", u32);
            if (n >= 8) jb_kv_hex64(&p, "u64_le", u64);
            jb_obj_close(&p);
            free(hex); free(asc);
        }
    } else if (!strcmp(name, "search_bytes")) {
        const char *pat = json_get_str(args, "pattern", "");
        const char *mode = json_get_str(args, "mode", "text");
        int maxr = (int)json_get_i64(args, "max_results", 32);
        uint8_t pbuf[128], mbuf[128];
        size_t plen = 0, pos = 0;
        bool is_hex = !strcmp(mode, "hex");
        if (maxr <= 0 || maxr > 256) maxr = 32;
        if (is_hex) {
            int n = analysis_parse_masked_hex(pat, pbuf, mbuf, (int)sizeof pbuf);
            if (n <= 0) {
                is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", "invalid hex/masked pattern"); jb_obj_close(&p);
            } else plen = (size_t)n;
        } else {
            plen = strlen(pat);
            if (plen == 0) {
                is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", "empty pattern"); jb_obj_close(&p);
            }
        }
        if (!is_err) {
            int found_n = 0;
            jb_obj_open(&p);
            jb_key(&p, "matches"); jb_arr_open(&p);
            while (found_n < maxr && pos < sc->bin.len) {
                size_t hit = is_hex
                    ? analysis_find_masked(&sc->bin, pbuf, mbuf, plen, pos, false)
                    : analysis_find_bytes(&sc->bin, (const uint8_t *)pat, plen, pos, false);
                uint64_t hva = 0;
                if (hit == SIZE_MAX) break;
                binary_off_to_va(&sc->bin, hit, &hva);
                jb_obj_open(&p);
                jb_kv_u64(&p, "off", (uint64_t)hit);
                jb_kv_hex64(&p, "va", hva);
                jb_obj_close(&p);
                found_n++;
                pos = hit + 1;
            }
            jb_arr_close(&p);
            jb_kv_i64(&p, "count", found_n);
            jb_obj_close(&p);
        }
    } else if (!strcmp(name, "get_xrefs")) {
        uint64_t va = 0;
        size_t off = 0;
        uint64_t span = json_get_u64(args, "span", 1);
        const char *dir = json_get_str(args, "direction", "both");
        IntelCtx ic;
        if (span == 0) span = 1;
        if (!parse_target_addr(sc, args, "va", NULL, "symbol", &va, &off)) {
            is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", "target va or symbol not found"); jb_obj_close(&p);
        } else {
            XrefEdge buf[128];
            const BinFunction *fn = scalpel_function_at(sc, va);
            scalpel_intel_ctx(sc, &ic);
            jb_obj_open(&p);
            jb_kv_hex64(&p, "va", va);
            if (!strcmp(dir, "to") || !strcmp(dir, "both")) {
                int n = analysis_xrefs_to(sc->xref_edges, sc->nxref_edges, va, span, buf, 128);
                jb_key(&p, "incoming"); jb_arr_open(&p);
                for (i = 0; i < n && i < 128; i++) {
                    const BinFunction *srcf = scalpel_function_at(sc, buf[i].from_va);
                    Insn ins;
                    disasm_at(&sc->bin, buf[i].from_off, buf[i].from_va, &ins);
                    jb_obj_open(&p);
                    jb_kv_hex64(&p, "from_va", buf[i].from_va);
                    jb_kv_str(&p, "from_func", srcf ? srcf->name : "");
                    jb_kv_hex64(&p, "to_va", buf[i].to_va);
                    jb_kv_str(&p, "kind", xref_kind_name(buf[i].kind));
                    jb_kv_str(&p, "insn", ins.text);
                    jb_obj_close(&p);
                }
                jb_arr_close(&p);
            }
            if ((!strcmp(dir, "from") || !strcmp(dir, "both")) && fn) {
                int n = analysis_xrefs_from(sc->xref_edges, sc->nxref_edges, fn->addr,
                                            fn->size ? fn->size : 0x400, buf, 128);
                jb_key(&p, "outgoing"); jb_arr_open(&p);
                for (i = 0; i < n && i < 128; i++) {
                    char tname[96];
                    int si = intel_find_string_at(&ic, buf[i].to_va);
                    intel_resolve_name(&ic, buf[i].to_va, tname, sizeof tname);
                    jb_obj_open(&p);
                    jb_kv_hex64(&p, "from_va", buf[i].from_va);
                    jb_kv_hex64(&p, "to_va", buf[i].to_va);
                    jb_kv_str(&p, "to_name", tname);
                    if (si >= 0) jb_kv_str(&p, "to_string", sc->strings[si].text);
                    jb_kv_str(&p, "kind", xref_kind_name(buf[i].kind));
                    jb_obj_close(&p);
                }
                jb_arr_close(&p);
            }
            jb_obj_close(&p);
        }
    } else if (!strcmp(name, "get_cfg")) {
        uint64_t va = 0; size_t off = 0;
        const BinFunction *fn;
        CfgBlock *cfg = NULL;
        int ncfg;
        if (!parse_target_addr(sc, args, "va", NULL, "symbol", &va, &off)) {
            if (sc->nfuncs > 0) va = sc->funcs[0].addr;
        }
        fn = scalpel_function_at(sc, va);
        if (!fn) {
            is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", "function not found"); jb_obj_close(&p);
        } else {
            ncfg = cfg_build(&sc->bin, fn->addr, fn->size ? fn->size : 0x400, &cfg);
            jb_obj_open(&p);
            jb_kv_hex64(&p, "va", fn->addr);
            jb_kv_str(&p, "name", fn->name);
            jb_kv_i64(&p, "block_count", ncfg > 0 ? ncfg : 0);
            jb_key(&p, "blocks"); jb_arr_open(&p);
            for (i = 0; i < ncfg; i++) {
                size_t coff = cfg[i].off;
                uint64_t cva = cfg[i].va;
                int li;
                jb_obj_open(&p);
                jb_kv_i64(&p, "id", i);
                jb_kv_hex64(&p, "va", cfg[i].va);
                jb_kv_u64(&p, "bytes", (uint64_t)cfg[i].bytes);
                jb_kv_i64(&p, "succ1", cfg[i].succ1);
                jb_kv_i64(&p, "succ2", cfg[i].succ2);
                jb_key(&p, "insns"); jb_arr_open(&p);
                for (li = 0; li < cfg[i].ninsn && li < 64; li++) {
                    Insn ins;
                    int step = disasm_at(&sc->bin, coff, cva, &ins);
                    if (step < 1) step = 1;
                    jb_str(&p, ins.text);
                    coff += (size_t)step; cva += (uint64_t)step;
                }
                jb_arr_close(&p);
                jb_obj_close(&p);
            }
            jb_arr_close(&p);
            jb_obj_close(&p);
            free(cfg);
        }
    } else if (!strcmp(name, "get_call_graph")) {
        uint64_t va = 0; size_t off = 0;
        int depth = (int)json_get_i64(args, "depth", 2);
        bool inc_callers = json_get_bool(args, "include_callers", true);
        CallGraphEdge edges[256];
        IntelCtx ic;
        int n;
        if (!parse_target_addr(sc, args, "va", NULL, "symbol", &va, &off)) {
            va = sc->bin.entry ? sc->bin.entry : (sc->nfuncs > 0 ? sc->funcs[0].addr : 0);
        }
        scalpel_intel_ctx(sc, &ic);
        n = intel_call_graph(&ic, va, depth, inc_callers, edges, 256);
        jb_obj_open(&p);
        jb_kv_hex64(&p, "root_va", va);
        jb_key(&p, "edges"); jb_arr_open(&p);
        for (i = 0; i < n; i++) {
            char fn1[96], fn2[96];
            intel_resolve_name(&ic, edges[i].from_va, fn1, sizeof fn1);
            intel_resolve_name(&ic, edges[i].to_va, fn2, sizeof fn2);
            jb_obj_open(&p);
            jb_kv_hex64(&p, "from_va", edges[i].from_va);
            jb_kv_str(&p, "from_name", fn1);
            jb_kv_hex64(&p, "to_va", edges[i].to_va);
            jb_kv_str(&p, "to_name", fn2);
            jb_kv_i64(&p, "depth", edges[i].depth);
            jb_obj_close(&p);
        }
        jb_arr_close(&p);
        jb_obj_close(&p);
    } else if (!strcmp(name, "decompile_function")) {
        uint64_t va = 0; size_t off = 0;
        const BinFunction *fn;
        IntelCtx ic;
        if (!parse_target_addr(sc, args, "va", NULL, "symbol", &va, &off)) {
            va = sc->bin.entry ? sc->bin.entry : (sc->nfuncs > 0 ? sc->funcs[0].addr : 0);
        }
        fn = scalpel_function_at(sc, va);
        if (!fn) {
            is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", "function not found"); jb_obj_close(&p);
        } else {
            FuncIntel fi;
            char *code = (char *)malloc(65536);
            char caps[160];
            scalpel_intel_ctx(sc, &ic);
            intel_analyze_func(&ic, fn, &fi);
            intel_format_caps(fi.caps, caps, sizeof caps);
            if (code) intel_decompile_func(&ic, fn, code, 65536);
            jb_obj_open(&p);
            jb_kv_hex64(&p, "va", fi.addr);
            jb_kv_str(&p, "name", fi.name);
            if (fi.proto[0]) jb_kv_str(&p, "prototype", fi.proto);
            jb_kv_u64(&p, "size", fi.size);
            jb_kv_i64(&p, "blocks", fi.nblocks);
            jb_kv_i64(&p, "edges", fi.nedges);
            jb_kv_i64(&p, "complexity", fi.complexity);
            jb_kv_i64(&p, "loops", fi.nloops);
            jb_kv_i64(&p, "stack_frame", fi.stack_frame);
            jb_kv_i64(&p, "inferred_args", fi.inferred_args);
            jb_kv_i64(&p, "risk_score", fi.risk_score);
            jb_kv_str(&p, "capabilities", caps);
            jb_kv_bool(&p, "is_flattened", fi.is_flattened);
            jb_key(&p, "callers"); jb_arr_open(&p);
            for (i = 0; i < fi.ncallers; i++) {
                char cn[96]; intel_resolve_name(&ic, fi.callers[i], cn, sizeof cn);
                jb_obj_open(&p); jb_kv_hex64(&p, "va", fi.callers[i]); jb_kv_str(&p, "name", cn); jb_obj_close(&p);
            }
            jb_arr_close(&p);
            jb_key(&p, "callees"); jb_arr_open(&p);
            for (i = 0; i < fi.ncallees; i++) {
                char cn[96]; intel_resolve_name(&ic, fi.callees[i], cn, sizeof cn);
                jb_obj_open(&p); jb_kv_hex64(&p, "va", fi.callees[i]); jb_kv_str(&p, "name", cn); jb_obj_close(&p);
            }
            jb_arr_close(&p);
            jb_key(&p, "strings"); jb_arr_open(&p);
            for (i = 0; i < fi.nstrs; i++)
                if (fi.str_idx[i] >= 0 && fi.str_idx[i] < sc->nstrings)
                    jb_str(&p, sc->strings[fi.str_idx[i]].text);
            jb_arr_close(&p);
            jb_kv_str(&p, "pseudocode", code ? code : "");
            jb_obj_close(&p);
            free(code);
        }
    } else if (!strcmp(name, "run_deobfuscation")) {
        int resolved = 0;
        scalpel_run_deobf(sc);
        for (i = 0; i < sc->deobf.nhashes; i++) if (sc->deobf.hashes[i].resolved[0]) resolved++;
        jb_obj_open(&p);
        jb_kv_bool(&p, "ran", sc->deobf_ran);
        jb_kv_i64(&p, "decoded_strings", sc->deobf.nstrs);
        jb_kv_i64(&p, "flattened_functions", sc->deobf.nflats);
        jb_kv_i64(&p, "api_hashes", sc->deobf.nhashes);
        jb_kv_i64(&p, "api_hashes_resolved", resolved);
        jb_kv_i64(&p, "annotations", sc->deobf.nannots);
        jb_obj_close(&p);
    } else if (!strcmp(name, "get_deobf_findings")) {
        const char *kind = json_get_str(args, "kind", "all");
        int lim = (int)json_get_i64(args, "limit", 64);
        if (lim <= 0 || lim > 512) lim = 64;
        if (!sc->deobf_ran) scalpel_run_deobf(sc);
        jb_obj_open(&p);
        if (!strcmp(kind, "all") || !strcmp(kind, "strings")) {
            jb_key(&p, "strings"); jb_arr_open(&p);
            for (i = 0; i < sc->deobf.nstrs && i < lim; i++) {
                const DecodedString *s = &sc->deobf.strs[i];
                jb_obj_open(&p);
                jb_kv_u64(&p, "off", (uint64_t)s->off);
                jb_kv_hex64(&p, "va", s->va);
                jb_kv_i64(&p, "len", s->len);
                jb_kv_u64(&p, "key", s->key);
                jb_kv_str(&p, "kind", s->kind == DEOBF_STR_STUB ? "xor_stub"
                                    : s->kind == DEOBF_STR_STACK ? "stack"
                                    : s->kind == DEOBF_STR_XOR_MULTI ? "xor_multi"
                                    : s->kind == DEOBF_STR_ADD ? "add_sub" : "xor_run");
                jb_kv_str(&p, "text", s->text);
                jb_obj_close(&p);
            }
            jb_arr_close(&p);
        }
        if (!strcmp(kind, "all") || !strcmp(kind, "flattened")) {
            jb_key(&p, "flattened"); jb_arr_open(&p);
            for (i = 0; i < sc->deobf.nflats && i < lim; i++) {
                const FlattenInfo *fl = &sc->deobf.flats[i];
                int k;
                jb_obj_open(&p);
                jb_kv_hex64(&p, "func_va", fl->func_addr);
                jb_kv_hex64(&p, "dispatcher_va", fl->dispatcher_va);
                jb_kv_i64(&p, "total_blocks", fl->nblocks);
                jb_kv_i64(&p, "dead_blocks", fl->ndead);
                jb_key(&p, "recovered_order"); jb_arr_open(&p);
                for (k = 0; k < fl->norder && k < 64; k++) {
                    jb_obj_open(&p);
                    jb_kv_hex64(&p, "va", fl->order[k]);
                    jb_kv_i64(&p, "state", fl->order_state[k]);
                    jb_obj_close(&p);
                }
                jb_arr_close(&p);
                jb_obj_close(&p);
            }
            jb_arr_close(&p);
        }
        if (!strcmp(kind, "all") || !strcmp(kind, "hashes")) {
            jb_key(&p, "hashes"); jb_arr_open(&p);
            for (i = 0; i < sc->deobf.nhashes && i < lim; i++) {
                const ApiHash *h = &sc->deobf.hashes[i];
                jb_obj_open(&p);
                jb_kv_hex64(&p, "hash", h->hash);
                jb_kv_u64(&p, "off", (uint64_t)h->off);
                jb_kv_str(&p, "algo", h->algo == HASH_ROR13 ? "ror13" : h->algo == HASH_CRC32 ? "crc32" : h->algo == HASH_DJB2 ? "djb2" : "fnv1a");
                jb_kv_str(&p, "resolved", h->resolved);
                jb_obj_close(&p);
            }
            jb_arr_close(&p);
        }
        if (!strcmp(kind, "all") || !strcmp(kind, "annotations")) {
            jb_key(&p, "annotations"); jb_arr_open(&p);
            for (i = 0; i < sc->deobf.nannots && i < lim; i++) {
                const DeobfAnnot *a = &sc->deobf.annots[i];
                jb_obj_open(&p);
                jb_kv_hex64(&p, "va", a->va);
                jb_kv_u64(&p, "off", (uint64_t)a->off);
                jb_kv_str(&p, "kind", a->kind == ANN_JUNK ? "junk" : a->kind == ANN_OPAQUE ? "opaque" : a->kind == ANN_ANTIDEBUG ? "antidebug" : "subst");
                jb_kv_str(&p, "note", a->note);
                jb_obj_close(&p);
            }
            jb_arr_close(&p);
        }
        jb_obj_close(&p);
    } else if (!strcmp(name, "resolve_api_hash")) {
        const char *apiname = json_get_str(args, "name", NULL);
        uint64_t hv = 0;
        jb_obj_open(&p);
        if (apiname && apiname[0]) {
            jb_kv_str(&p, "name", apiname);
            jb_kv_hex64(&p, "ror13", deobf_hash_ror13(apiname));
            jb_kv_hex64(&p, "crc32", deobf_hash_crc32(apiname));
            jb_kv_hex64(&p, "djb2", deobf_hash_djb2(apiname));
            jb_kv_hex64(&p, "fnv1a", deobf_hash_fnv1a(apiname));
        }
        if (json_get_addr(args, "hash", &hv)) {
            char resolved[96];
            int algo = -1;
            bool ok = deobf_resolve_hash((uint32_t)hv, -1, &algo, resolved, sizeof resolved);
            jb_kv_hex64(&p, "hash", (uint32_t)hv);
            jb_kv_bool(&p, "matched", ok);
            if (ok) {
                jb_kv_str(&p, "resolved", resolved);
                jb_kv_str(&p, "algo", algo == HASH_ROR13 ? "ror13" : algo == HASH_CRC32 ? "crc32" : algo == HASH_DJB2 ? "djb2" : "fnv1a");
            }
        }
        jb_obj_close(&p);
    } else if (!strcmp(name, "patch_bytes")) {
        uint64_t va = 0; size_t off = 0;
        const char *hex = json_get_str(args, "hex", "");
        const char *aid = json_get_str(args, "agent_id", "");
        uint8_t bytes[256], mask[256];
        int n = analysis_parse_masked_hex(hex, bytes, mask, (int)sizeof bytes);
        if (n <= 0 || !parse_target_addr(sc, args, "va", "offset", NULL, &va, &off)) {
            is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", "invalid address or hex bytes"); jb_obj_close(&p);
        } else {
            CollabLock *conflict = collab_find_conflict_lock(&sc->collab, aid, va, va + (uint64_t)n);
            if (conflict) {
                is_err = true;
                jb_obj_open(&p);
                jb_kv_str(&p, "error", "range locked by another agent");
                jb_kv_str(&p, "locked_by", conflict->agent_id);
                jb_kv_str(&p, "reason", conflict->reason);
                jb_obj_close(&p);
            } else {
                int patched = scalpel_patch_bytes(sc, off, bytes, (size_t)n);
                jb_obj_open(&p);
                jb_kv_hex64(&p, "va", va);
                jb_kv_u64(&p, "off", (uint64_t)off);
                jb_kv_i64(&p, "bytes_patched", patched);
                jb_kv_i64(&p, "total_patches", sc->npatch);
                jb_obj_close(&p);
                mutated = true;
            }
        }
    } else if (!strcmp(name, "patch_manage")) {
        const char *act = json_get_str(args, "action", "list");
        jb_obj_open(&p);
        if (!strcmp(act, "undo")) {
            jb_kv_bool(&p, "ok", scalpel_undo_patch(sc));
            jb_kv_i64(&p, "total_patches", sc->npatch);
            mutated = true;
        } else if (!strcmp(act, "revert")) {
            scalpel_revert_patches(sc);
            jb_kv_bool(&p, "ok", true);
            jb_kv_i64(&p, "total_patches", sc->npatch);
            mutated = true;
        } else if (!strcmp(act, "save")) {
            jb_kv_bool(&p, "ok", scalpel_save(sc));
            jb_kv_bool(&p, "dirty", sc->dirty);
        } else {
            jb_kv_i64(&p, "total_patches", sc->npatch);
            jb_kv_bool(&p, "dirty", sc->dirty);
            jb_key(&p, "patches"); jb_arr_open(&p);
            for (i = 0; i < sc->ntracked; i++) {
                size_t o = sc->patches[i].off;
                uint64_t pva = 0;
                if (o >= sc->bin.len || sc->bin.data[o] == sc->patches[i].orig) continue;
                binary_off_to_va(&sc->bin, o, &pva);
                jb_obj_open(&p);
                jb_kv_u64(&p, "off", (uint64_t)o);
                jb_kv_hex64(&p, "va", pva);
                jb_kv_u64(&p, "orig", sc->patches[i].orig);
                jb_kv_u64(&p, "val", sc->bin.data[o]);
                jb_obj_close(&p);
            }
            jb_arr_close(&p);
        }
        jb_obj_close(&p);
    } else if (!strcmp(name, "rename_symbol")) {
        uint64_t va = 0;
        const char *rname = json_get_str(args, "name", "");
        const char *author = json_get_str(args, "author", "agent");
        if (!json_get_addr(args, "va", &va)) {
            is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", "invalid va"); jb_obj_close(&p);
        } else {
            scalpel_rename(sc, va, rname, author);
            jb_obj_open(&p); jb_kv_bool(&p, "ok", true); jb_kv_hex64(&p, "va", va); jb_kv_str(&p, "name", rname); jb_obj_close(&p);
            mutated = true;
        }
    } else if (!strcmp(name, "set_comment")) {
        uint64_t va = 0;
        const char *text = json_get_str(args, "text", "");
        const char *author = json_get_str(args, "author", "agent");
        if (!json_get_addr(args, "va", &va)) {
            is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", "invalid va"); jb_obj_close(&p);
        } else {
            scalpel_set_comment(sc, va, text, author);
            jb_obj_open(&p); jb_kv_bool(&p, "ok", true); jb_kv_hex64(&p, "va", va); jb_kv_str(&p, "text", text); jb_obj_close(&p);
            mutated = true;
        }
    } else if (!strcmp(name, "set_prototype")) {
        uint64_t va = 0;
        const char *sig = json_get_str(args, "signature", "");
        const char *author = json_get_str(args, "author", "agent");
        if (!json_get_addr(args, "va", &va)) {
            is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", "invalid va"); jb_obj_close(&p);
        } else {
            scalpel_set_proto(sc, va, sig, author);
            jb_obj_open(&p); jb_kv_bool(&p, "ok", true); jb_kv_hex64(&p, "va", va); jb_kv_str(&p, "signature", sig); jb_obj_close(&p);
            mutated = true;
        }
    } else if (!strcmp(name, "manage_bookmarks")) {
        const char *act = json_get_str(args, "action", "list");
        if (!strcmp(act, "toggle")) {
            uint64_t va = 0; size_t off = 0;
            if (parse_target_addr(sc, args, "va", "offset", NULL, &va, &off)) {
                size_t saved = sc->cursor;
                sc->cursor = off;
                scalpel_toggle_bookmark(sc);
                sc->cursor = saved;
                mutated = true;
            }
        }
        jb_obj_open(&p);
        jb_key(&p, "bookmarks"); jb_arr_open(&p);
        for (i = 0; i < sc->nmarks; i++) {
            uint64_t bva = 0; binary_off_to_va(&sc->bin, sc->marks[i].off, &bva);
            jb_obj_open(&p);
            jb_kv_u64(&p, "off", (uint64_t)sc->marks[i].off);
            jb_kv_hex64(&p, "va", bva);
            jb_kv_str(&p, "note", sc->marks[i].note);
            jb_obj_close(&p);
        }
        jb_arr_close(&p);
        jb_obj_close(&p);
    } else if (!strcmp(name, "get_annotations")) {
        CollabHub *h = &sc->collab;
        jb_obj_open(&p);
        jb_key(&p, "renames"); jb_arr_open(&p);
        for (i = 0; i < h->nrenames; i++) {
            jb_obj_open(&p); jb_kv_hex64(&p, "va", h->renames[i].va); jb_kv_str(&p, "name", h->renames[i].name); jb_kv_str(&p, "author", h->renames[i].author); jb_obj_close(&p);
        }
        jb_arr_close(&p);
        jb_key(&p, "comments"); jb_arr_open(&p);
        for (i = 0; i < h->ncomments; i++) {
            jb_obj_open(&p); jb_kv_hex64(&p, "va", h->comments[i].va); jb_kv_str(&p, "text", h->comments[i].text); jb_kv_str(&p, "author", h->comments[i].author); jb_obj_close(&p);
        }
        jb_arr_close(&p);
        jb_key(&p, "prototypes"); jb_arr_open(&p);
        for (i = 0; i < h->nprotos; i++) {
            jb_obj_open(&p); jb_kv_hex64(&p, "va", h->protos[i].va); jb_kv_str(&p, "signature", h->protos[i].sig); jb_kv_str(&p, "author", h->protos[i].author); jb_obj_close(&p);
        }
        jb_arr_close(&p);
        jb_key(&p, "bookmarks"); jb_arr_open(&p);
        for (i = 0; i < sc->nmarks; i++) {
            jb_obj_open(&p); jb_kv_u64(&p, "off", (uint64_t)sc->marks[i].off); jb_kv_str(&p, "note", sc->marks[i].note); jb_obj_close(&p);
        }
        jb_arr_close(&p);
        jb_obj_close(&p);
    } else if (!strcmp(name, "agent_register")) {
        const char *aid = json_get_str(args, "agent_id", "");
        const char *aname = json_get_str(args, "name", aid);
        const char *role = json_get_str(args, "role", "reverser");
        const char *caps = json_get_str(args, "capabilities", "");
        uint64_t fva = 0;
        CollabAgent *a;
        json_get_addr(args, "focus_va", &fva);
        a = collab_agent_register(&sc->collab, aid, aname, role, caps, fva);
        if (!a) { is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", "agent_id required"); jb_obj_close(&p); }
        else {
            jb_obj_open(&p);
            jb_kv_str(&p, "agent_id", a->id);
            jb_kv_str(&p, "name", a->name);
            jb_kv_str(&p, "role", a->role);
            jb_kv_str(&p, "status", collab_agent_status_name(a->status));
            jb_kv_i64(&p, "total_agents", sc->collab.nagents);
            jb_kv_str(&p, "chronicle_branch", sc->collab.chron.head_branch);
            jb_obj_close(&p);
            mutated = true;
        }
    } else if (!strcmp(name, "agent_list")) {
        emit_collab_state(sc, &p);
    } else if (!strcmp(name, "agent_heartbeat")) {
        const char *aid = json_get_str(args, "agent_id", "");
        int st = parse_agent_status_str(json_get_str(args, "status", ""), AGENT_ACTIVE);
        uint64_t fva = 0;
        int tid = (int)json_get_i64(args, "task_id", -1);
        int since = (int)json_get_i64(args, "since_seq", 0);
        int open_tasks = 0;
        CollabAgent *a;
        json_get_addr(args, "focus_va", &fva);
        collab_agent_heartbeat(&sc->collab, aid, st, fva, tid);
        a = collab_agent_find(&sc->collab, aid);
        for (i = 0; i < sc->collab.ntasks; i++) if (sc->collab.tasks[i].status == TASK_OPEN) open_tasks++;
        jb_obj_open(&p);
        jb_kv_bool(&p, "ok", a != NULL);
        jb_kv_i64(&p, "unread_messages", a ? collab_msg_unread(&sc->collab, a->id, a->role, since) : 0);
        jb_kv_i64(&p, "open_tasks", open_tasks);
        jb_kv_u64(&p, "collab_rev", sc->collab.rev);
        jb_kv_u64(&p, "chronicle_lamport", sc->collab.chron.lamport);
        jb_obj_close(&p);
        mutated = true;
    } else if (!strcmp(name, "task_create")) {
        uint64_t tva = 0;
        CollabTask *t;
        json_get_addr(args, "target_va", &tva);
        t = collab_task_create(&sc->collab,
                               json_get_str(args, "title", ""),
                               json_get_str(args, "description", ""),
                               tva, (int)json_get_i64(args, "priority", 1),
                               (int)json_get_i64(args, "depends_on", 0),
                               json_get_str(args, "created_by", "agent"),
                               json_get_str(args, "assign_to", ""));
        if (!t) { is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", "title required"); jb_obj_close(&p); }
        else {
            jb_obj_open(&p);
            jb_kv_i64(&p, "task_id", t->id);
            jb_kv_str(&p, "title", t->title);
            jb_kv_str(&p, "status", collab_task_status_name(t->status));
            jb_kv_hex64(&p, "target_va", t->target_va);
            jb_obj_close(&p);
            mutated = true;
        }
    } else if (!strcmp(name, "task_auto_plan")) {
        IntelCtx ic;
        BinaryTriage tr;
        int created;
        scalpel_intel_ctx(sc, &ic);
        intel_triage(&ic, &tr);
        created = collab_auto_plan(&sc->collab, &tr, &sc->deobf, sc->deobf_ran,
                                   json_get_str(args, "author", "coordinator"));
        jb_obj_open(&p);
        jb_kv_i64(&p, "tasks_created", created);
        jb_kv_i64(&p, "total_tasks", sc->collab.ntasks);
        jb_obj_close(&p);
        mutated = true;
    } else if (!strcmp(name, "task_list")) {
        const char *st_f = json_get_str(args, "status", "");
        const char *as_f = json_get_str(args, "assignee", "");
        int st_want = parse_task_status_str(st_f, -1);
        jb_obj_open(&p);
        jb_key(&p, "tasks"); jb_arr_open(&p);
        for (i = 0; i < sc->collab.ntasks; i++) {
            const CollabTask *t = &sc->collab.tasks[i];
            if (st_want >= 0 && t->status != st_want) continue;
            if (as_f[0] && strcmp(t->assignee, as_f)) continue;
            jb_obj_open(&p);
            jb_kv_i64(&p, "id", t->id);
            jb_kv_str(&p, "title", t->title);
            jb_kv_str(&p, "description", t->desc);
            jb_kv_hex64(&p, "target_va", t->target_va);
            jb_kv_i64(&p, "priority", t->priority);
            jb_kv_str(&p, "status", collab_task_status_name(t->status));
            jb_kv_str(&p, "assignee", t->assignee);
            jb_kv_i64(&p, "depends_on", t->depends_on);
            jb_kv_str(&p, "result", t->result);
            jb_obj_close(&p);
        }
        jb_arr_close(&p);
        jb_obj_close(&p);
    } else if (!strcmp(name, "task_claim")) {
        int tid = (int)json_get_i64(args, "task_id", 0);
        const char *aid = json_get_str(args, "agent_id", "");
        bool auto_lock = json_get_bool(args, "auto_lock", true);
        char err[160]; err[0] = '\0';
        if (!collab_task_claim(&sc->collab, tid, aid, auto_lock, err, sizeof err)) {
            is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", err); jb_obj_close(&p);
        } else {
            CollabTask *t = collab_task_find(&sc->collab, tid);
            jb_obj_open(&p);
            jb_kv_bool(&p, "ok", true);
            jb_kv_i64(&p, "task_id", tid);
            jb_kv_str(&p, "assignee", aid);
            jb_kv_hex64(&p, "target_va", t ? t->target_va : 0);
            jb_obj_close(&p);
            mutated = true;
        }
    } else if (!strcmp(name, "task_update")) {
        int tid = (int)json_get_i64(args, "task_id", 0);
        const char *aid = json_get_str(args, "agent_id", "");
        int st = parse_task_status_str(json_get_str(args, "status", ""), -1);
        const char *res = json_get_str(args, "result", "");
        const char *ho = json_get_str(args, "handoff_to", "");
        char err[160]; err[0] = '\0';
        if (!collab_task_update(&sc->collab, tid, aid, st, res, ho, err, sizeof err)) {
            is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", err); jb_obj_close(&p);
        } else {
            CollabTask *t = collab_task_find(&sc->collab, tid);
            jb_obj_open(&p);
            jb_kv_bool(&p, "ok", true);
            jb_kv_i64(&p, "task_id", tid);
            jb_kv_str(&p, "status", t ? collab_task_status_name(t->status) : "");
            jb_kv_str(&p, "assignee", t ? t->assignee : "");
            jb_obj_close(&p);
            mutated = true;
        }
    } else if (!strcmp(name, "claim_lock")) {
        const char *act = json_get_str(args, "action", "acquire");
        const char *aid = json_get_str(args, "agent_id", "");
        if (!strcmp(act, "release")) {
            uint64_t sva = 0;
            json_get_addr(args, "start_va", &sva);
            bool ok = collab_lock_release(&sc->collab, aid, (int)json_get_i64(args, "lock_id", 0), sva);
            jb_obj_open(&p); jb_kv_bool(&p, "released", ok); jb_obj_close(&p);
            mutated = ok;
        } else {
            uint64_t sva = 0, eva = 0;
            int lid = 0;
            char err[160]; err[0] = '\0';
            json_get_addr(args, "start_va", &sva);
            if (!json_get_addr(args, "end_va", &eva)) eva = sva + 1;
            if (!collab_lock_acquire(&sc->collab, aid, sva, eva,
                                     json_get_str(args, "reason", "analysis"),
                                     (int)json_get_i64(args, "lease_sec", 300),
                                     err, sizeof err, &lid)) {
                is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", err); jb_obj_close(&p);
            } else {
                jb_obj_open(&p); jb_kv_bool(&p, "ok", true); jb_kv_i64(&p, "lock_id", lid); jb_obj_close(&p);
                mutated = true;
            }
        }
    } else if (!strcmp(name, "finding_add")) {
        uint64_t va = 0;
        CollabFinding *f;
        json_get_addr(args, "va", &va);
        f = collab_finding_add(&sc->collab, va, json_get_u64(args, "len", 0),
                               json_get_str(args, "category", "note"),
                               parse_severity_str(json_get_str(args, "severity", "info"), 0),
                               (int)json_get_i64(args, "confidence", 70),
                               json_get_str(args, "title", ""),
                               json_get_str(args, "detail", ""),
                               json_get_str(args, "author", "agent"));
        if (!f) { is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", "title required"); jb_obj_close(&p); }
        else {
            jb_obj_open(&p);
            jb_kv_i64(&p, "finding_id", f->id);
            jb_kv_str(&p, "status", collab_finding_status_name(f->status));
            jb_kv_hex64(&p, "va", f->va);
            jb_obj_close(&p);
            mutated = true;
        }
    } else if (!strcmp(name, "finding_review")) {
        int fid = (int)json_get_i64(args, "finding_id", 0);
        const char *rev = json_get_str(args, "reviewer", "verifier");
        int st = parse_finding_status_str(json_get_str(args, "status", "verified"), FINDING_VERIFIED);
        int conf = (int)json_get_i64(args, "confidence", -1);
        const char *note = json_get_str(args, "note", "");
        char err[160]; err[0] = '\0';
        if (!collab_finding_review(&sc->collab, fid, rev, st, conf, note, err, sizeof err)) {
            is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", err); jb_obj_close(&p);
        } else {
            CollabFinding *f = collab_finding_find(&sc->collab, fid);
            jb_obj_open(&p);
            jb_kv_bool(&p, "ok", true);
            jb_kv_i64(&p, "finding_id", fid);
            jb_kv_str(&p, "status", f ? collab_finding_status_name(f->status) : "");
            jb_kv_i64(&p, "confidence", f ? f->confidence : 0);
            jb_obj_close(&p);
            mutated = true;
        }
    } else if (!strcmp(name, "finding_list")) {
        const char *st_f = json_get_str(args, "status", "");
        const char *cat_f = json_get_str(args, "category", "");
        const char *au_f = json_get_str(args, "author", "");
        int st_want = parse_finding_status_str(st_f, -1);
        jb_obj_open(&p);
        jb_key(&p, "findings"); jb_arr_open(&p);
        for (i = 0; i < sc->collab.nfindings; i++) {
            const CollabFinding *f = &sc->collab.findings[i];
            if (st_want >= 0 && f->status != st_want) continue;
            if (cat_f[0] && strcmp(f->category, cat_f)) continue;
            if (au_f[0] && strcmp(f->author, au_f)) continue;
            jb_obj_open(&p);
            jb_kv_i64(&p, "id", f->id);
            jb_kv_hex64(&p, "va", f->va);
            jb_kv_str(&p, "category", f->category);
            jb_kv_str(&p, "severity", collab_severity_name(f->severity));
            jb_kv_i64(&p, "confidence", f->confidence);
            jb_kv_str(&p, "status", collab_finding_status_name(f->status));
            jb_kv_str(&p, "title", f->title);
            jb_kv_str(&p, "detail", f->detail);
            jb_kv_str(&p, "author", f->author);
            jb_kv_str(&p, "reviewed_by", f->reviewed_by);
            jb_kv_str(&p, "review_note", f->review_note);
            jb_obj_close(&p);
        }
        jb_arr_close(&p);
        jb_obj_close(&p);
    } else if (!strcmp(name, "message_send")) {
        uint64_t rva = 0;
        CollabMsg *m;
        json_get_addr(args, "ref_va", &rva);
        m = collab_msg_send(&sc->collab,
                            json_get_str(args, "from", "agent"),
                            json_get_str(args, "to", "*"),
                            json_get_str(args, "topic", "general"),
                            rva, json_get_str(args, "body", ""));
        if (!m) { is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", "body required"); jb_obj_close(&p); }
        else {
            jb_obj_open(&p); jb_kv_i64(&p, "seq", m->seq); jb_kv_str(&p, "to", m->to); jb_obj_close(&p);
            mutated = true;
        }
    } else if (!strcmp(name, "message_read")) {
        int since = (int)json_get_i64(args, "since_seq", 0);
        const char *fa = json_get_str(args, "for_agent", "");
        const char *rl = json_get_str(args, "role", "");
        const char *tp = json_get_str(args, "topic", "");
        int lim = (int)json_get_i64(args, "limit", 50);
        char rtag[48];
        int emitted = 0;
        snprintf(rtag, sizeof rtag, "@%s", rl);
        if (lim <= 0 || lim > 256) lim = 50;
        jb_obj_open(&p);
        jb_key(&p, "messages"); jb_arr_open(&p);
        for (i = 0; i < sc->collab.nmsgs && emitted < lim; i++) {
            const CollabMsg *m = &sc->collab.msgs[i];
            if (m->seq <= since) continue;
            if (tp[0] && strcmp(m->topic, tp)) continue;
            if (fa[0] && strcmp(m->to, "*") && strcmp(m->to, fa) &&
                strcmp(m->from, fa) && !(rl[0] && !strcmp(m->to, rtag)))
                continue;
            jb_obj_open(&p);
            jb_kv_i64(&p, "seq", m->seq);
            jb_kv_str(&p, "from", m->from);
            jb_kv_str(&p, "to", m->to);
            jb_kv_str(&p, "topic", m->topic);
            jb_kv_hex64(&p, "ref_va", m->ref_va);
            jb_kv_str(&p, "body", m->body);
            jb_kv_i64(&p, "timestamp", m->timestamp);
            jb_obj_close(&p);
            emitted++;
        }
        jb_arr_close(&p);
        jb_kv_i64(&p, "latest_seq", sc->collab.next_msg_seq - 1);
        jb_obj_close(&p);
    } else if (!strcmp(name, "export_report")) {
        const char *wp = json_get_str(args, "write_path", "");
        IntelCtx ic;
        BinaryTriage tr;
        char *md = (char *)malloc(131072);
        size_t n = 0;
        scalpel_intel_ctx(sc, &ic);
        intel_triage(&ic, &tr);
        if (md) n = collab_export_report_md(&sc->collab, &sc->bin, &tr, &sc->deobf, sc->deobf_ran, md, 131072);
        if (wp[0] && md) {
            FILE *f = fopen(wp, "wb");
            if (f) { fwrite(md, 1, n, f); fclose(f); }
        }
        tool_wrap_text(out, id, md ? md : "", false);
        free(md);
        jb_free(&p);
        return;
    } else if (!strcmp(name, "chronicle_status")) {
        emit_chronicle_status(sc, &p);
    } else if (!strcmp(name, "chronicle_commit")) {
        char cid[65];
        const char *msg = json_get_str(args, "message", "checkpoint");
        const char *au = json_get_str(args, "author", "agent");
        const char *rl = json_get_str(args, "role", "analyst");
        if (!scalpel_chronicle_commit(sc, au, rl, msg, cid)) {
            is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", "commit failed"); jb_obj_close(&p);
        } else {
            jb_obj_open(&p);
            jb_kv_bool(&p, "ok", true);
            jb_kv_str(&p, "commit_id", cid);
            jb_kv_str(&p, "branch", sc->collab.chron.head_branch);
            jb_kv_u64(&p, "lamport", sc->collab.chron.lamport);
            jb_obj_close(&p);
            mutated = true;
        }
    } else if (!strcmp(name, "chronicle_log")) {
        const char *ref = json_get_str(args, "ref", "HEAD");
        int lim = (int)json_get_i64(args, "limit", 32);
        int idxs[128], n;
        if (lim <= 0 || lim > 128) lim = 32;
        n = chron_log(&sc->collab.chron, ref, idxs, lim);
        jb_obj_open(&p);
        jb_kv_str(&p, "ref", ref);
        jb_key(&p, "commits"); jb_arr_open(&p);
        for (i = 0; i < n; i++) {
            const ChronCommit *c = &sc->collab.chron.commits[idxs[i]];
            jb_obj_open(&p);
            jb_kv_str(&p, "id", c->id);
            jb_kv_str(&p, "parent1", c->parent1);
            if (c->parent2[0]) jb_kv_str(&p, "parent2", c->parent2);
            jb_kv_str(&p, "branch", c->branch);
            jb_kv_str(&p, "author", c->author);
            jb_kv_str(&p, "role", c->role);
            jb_kv_str(&p, "message", c->message);
            jb_kv_u64(&p, "lamport", c->lamport);
            jb_kv_i64(&p, "timestamp", c->timestamp);
            jb_kv_hex64(&p, "focus_va", c->focus_va);
            jb_kv_i64(&p, "patches", c->snap.npatches);
            jb_kv_i64(&p, "renames", c->snap.nrenames);
            jb_kv_i64(&p, "comments", c->snap.ncomments);
            jb_kv_i64(&p, "findings", c->snap.nfindings);
            jb_obj_close(&p);
        }
        jb_arr_close(&p);
        jb_obj_close(&p);
    } else if (!strcmp(name, "chronicle_branch")) {
        const char *act = json_get_str(args, "action", "list");
        const char *bname = json_get_str(args, "name", "");
        char err[160]; err[0] = '\0';
        if (!strcmp(act, "create")) {
            if (!chron_create_branch(&sc->collab.chron, bname,
                                     json_get_str(args, "from_ref", "HEAD"),
                                     json_get_str(args, "owner", "agent"),
                                     json_get_str(args, "desc", ""), err, sizeof err)) {
                is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", err); jb_obj_close(&p);
            } else {
                jb_obj_open(&p); jb_kv_bool(&p, "ok", true); jb_kv_str(&p, "branch", bname); jb_obj_close(&p);
                mutated = true;
            }
        } else if (!strcmp(act, "delete")) {
            if (!chron_delete_branch(&sc->collab.chron, bname, err, sizeof err)) {
                is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", err); jb_obj_close(&p);
            } else {
                jb_obj_open(&p); jb_kv_bool(&p, "ok", true); jb_kv_str(&p, "deleted", bname); jb_obj_close(&p);
                mutated = true;
            }
        } else {
            jb_obj_open(&p);
            jb_kv_str(&p, "head_branch", sc->collab.chron.head_branch);
            jb_key(&p, "branches"); jb_arr_open(&p);
            for (i = 0; i < sc->collab.chron.nbranches; i++) {
                const ChronBranch *b = &sc->collab.chron.branches[i];
                jb_obj_open(&p);
                jb_kv_str(&p, "name", b->name);
                jb_kv_str(&p, "tip", b->tip);
                jb_kv_str(&p, "owner", b->owner);
                jb_kv_str(&p, "desc", b->desc);
                jb_kv_bool(&p, "active", !strcmp(b->name, sc->collab.chron.head_branch));
                jb_obj_close(&p);
            }
            jb_arr_close(&p);
            jb_obj_close(&p);
        }
    } else if (!strcmp(name, "chronicle_checkout")) {
        const char *ref = json_get_str(args, "ref", "");
        char err[160]; err[0] = '\0';
        if (!scalpel_chronicle_checkout(sc, ref, err, sizeof err)) {
            is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", err); jb_obj_close(&p);
        } else {
            emit_chronicle_status(sc, &p);
            mutated = true;
        }
    } else if (!strcmp(name, "chronicle_diff")) {
        const char *from_r = json_get_str(args, "from", "HEAD");
        const char *to_r = json_get_str(args, "to", "");
        int fi = chron_resolve_ref(&sc->collab.chron, from_r);
        ChronSnapshot cur;
        ChronDiffSummary ds;
        chron_snapshot_init(&cur);
        if (fi < 0) {
            is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", "from ref not found"); jb_obj_close(&p);
        } else if (to_r[0]) {
            int ti = chron_resolve_ref(&sc->collab.chron, to_r);
            if (ti < 0) {
                is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", "to ref not found"); jb_obj_close(&p);
            } else {
                chron_diff_snapshots(&sc->collab.chron.commits[fi].snap,
                                     &sc->collab.chron.commits[ti].snap, &ds, &p);
            }
        } else {
            scalpel_chronicle_capture(sc, &cur);
            chron_diff_snapshots(&sc->collab.chron.commits[fi].snap, &cur, &ds, &p);
            chron_snapshot_free(&cur);
        }
    } else if (!strcmp(name, "chronicle_merge")) {
        const char *src = json_get_str(args, "source", "");
        const char *st_s = json_get_str(args, "strategy", "strict");
        ChronMergeStrategy strat = !strcmp(st_s, "ours") ? CHRON_MERGE_OURS
                                 : !strcmp(st_s, "theirs") ? CHRON_MERGE_THEIRS : CHRON_MERGE_STRICT;
        ChronMergeResult res;
        memset(&res, 0, sizeof res);
        if (!scalpel_chronicle_merge(sc, src, json_get_str(args, "author", "agent"),
                                     json_get_str(args, "role", "coordinator"),
                                     strat, json_get_str(args, "message", ""), &res)) {
            is_err = true;
            jb_obj_open(&p);
            jb_kv_bool(&p, "ok", false);
            jb_kv_str(&p, "error", res.error);
            jb_kv_i64(&p, "conflicts_count", res.nconflicts);
            jb_key(&p, "conflicts"); jb_arr_open(&p);
            for (i = 0; i < res.nconflicts; i++) {
                jb_obj_open(&p);
                jb_kv_str(&p, "kind", res.conflicts[i].kind == CONFLICT_PATCH ? "patch"
                                    : res.conflicts[i].kind == CONFLICT_RENAME ? "rename"
                                    : res.conflicts[i].kind == CONFLICT_COMMENT ? "comment"
                                    : res.conflicts[i].kind == CONFLICT_PROTO ? "proto" : "finding");
                jb_kv_hex64(&p, "location", res.conflicts[i].loc);
                jb_kv_str(&p, "ours", res.conflicts[i].ours);
                jb_kv_str(&p, "theirs", res.conflicts[i].theirs);
                jb_obj_close(&p);
            }
            jb_arr_close(&p);
            jb_obj_close(&p);
        } else {
            jb_obj_open(&p);
            jb_kv_bool(&p, "ok", true);
            jb_kv_bool(&p, "fast_forward", res.fast_forward);
            jb_kv_bool(&p, "already_up_to_date", res.already_up_to_date);
            jb_kv_str(&p, "commit_id", res.merge_commit_id);
            if (res.base_commit_id[0]) jb_kv_str(&p, "lca_base", res.base_commit_id);
            jb_obj_close(&p);
            mutated = true;
        }
    } else if (!strcmp(name, "chronicle_tag")) {
        const char *act = json_get_str(args, "action", "list");
        char err[160]; err[0] = '\0';
        if (!strcmp(act, "create")) {
            const char *tn = json_get_str(args, "name", "");
            if (!chron_create_tag(&sc->collab.chron, tn,
                                  json_get_str(args, "target_ref", "HEAD"),
                                  json_get_str(args, "author", "agent"),
                                  json_get_str(args, "note", ""), err, sizeof err)) {
                is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", err); jb_obj_close(&p);
            } else {
                jb_obj_open(&p); jb_kv_bool(&p, "ok", true); jb_kv_str(&p, "tag", tn); jb_obj_close(&p);
                mutated = true;
            }
        } else {
            jb_obj_open(&p);
            jb_key(&p, "tags"); jb_arr_open(&p);
            for (i = 0; i < sc->collab.chron.ntags; i++) {
                jb_obj_open(&p);
                jb_kv_str(&p, "name", sc->collab.chron.tags[i].name);
                jb_kv_str(&p, "commit_id", sc->collab.chron.tags[i].commit_id);
                jb_kv_str(&p, "author", sc->collab.chron.tags[i].author);
                jb_kv_str(&p, "note", sc->collab.chron.tags[i].note);
                jb_obj_close(&p);
            }
            jb_arr_close(&p);
            jb_obj_close(&p);
        }
    } else if (!strcmp(name, "chronicle_export_bundle")) {
        const char *fp = json_get_str(args, "file_path", "");
        if (fp[0]) {
            bool ok = chron_save_file(&sc->collab.chron, fp);
            if (!ok) is_err = true;
            jb_obj_open(&p); jb_kv_bool(&p, "ok", ok); jb_kv_str(&p, "file_path", fp); jb_kv_i64(&p, "commits", sc->collab.chron.ncommits); jb_obj_close(&p);
        } else {
            chron_export_bundle_json(&sc->collab.chron, &p);
        }
    } else if (!strcmp(name, "chronicle_import_bundle")) {
        const char *fp = json_get_str(args, "file_path", "");
        const JsonVal *bundle = json_obj_get(args, "bundle");
        const char *peer = json_get_str(args, "peer_name", "peer");
        bool force = json_get_bool(args, "force_binary", false);
        ChronSyncStats st;
        bool ok = false;
        memset(&st, 0, sizeof st);
        if (bundle && bundle->type == JSON_OBJ) {
            ok = chron_import_bundle_json(&sc->collab.chron, bundle, peer, force, &st);
        } else if (fp[0]) {
            ok = chron_load_file(&sc->collab.chron, fp);
            if (!ok) snprintf(st.error, sizeof st.error, "failed to load bundle from %s", fp);
        } else {
            snprintf(st.error, sizeof st.error, "provide bundle object or file_path");
        }
        if (!ok) {
            is_err = true; jb_obj_open(&p); jb_kv_str(&p, "error", st.error); jb_kv_bool(&p, "binary_mismatch", st.binary_mismatch); jb_obj_close(&p);
        } else {
            jb_obj_open(&p);
            jb_kv_bool(&p, "ok", true);
            jb_kv_i64(&p, "commits_imported", st.commits_imported);
            jb_kv_i64(&p, "commits_duplicate", st.commits_duplicate);
            jb_kv_i64(&p, "branches_updated", st.branches_updated);
            jb_kv_i64(&p, "branches_created", st.branches_created);
            jb_kv_i64(&p, "tags_imported", st.tags_imported);
            jb_kv_i64(&p, "total_commits", sc->collab.chron.ncommits);
            jb_obj_close(&p);
            mutated = true;
        }
    } else if (!strcmp(name, "gui_control")) {
        const char *act = json_get_str(args, "action", "status");
        CollabGuiCmd cmd;
        memset(&cmd, 0, sizeof cmd);
        snprintf(cmd.author, sizeof cmd.author, "%s", json_get_str(args, "author", "agent"));
        if (!strcmp(act, "status")) {
            uint64_t cva = 0;
            binary_off_to_va(&sc->bin, sc->cursor, &cva);
            jb_obj_open(&p);
            jb_kv_bool(&p, "gui_attached", sc->collab.gui_attached);
            jb_kv_i64(&p, "page", sc->collab.gui_page);
            jb_kv_hex64(&p, "cursor_va", cva);
            jb_kv_u64(&p, "cursor_off", (uint64_t)sc->cursor);
            jb_kv_bool(&p, "patch_mode", sc->patch_mode);
            jb_kv_bool(&p, "show_entropy", sc->show_entropy);
            jb_kv_bool(&p, "show_console", sc->show_console);
            jb_kv_bool(&p, "light_mode", sc->collab.gui_light_mode);
            jb_obj_close(&p);
        } else {
            if (!strcmp(act, "goto")) {
                cmd.kind = GUI_CMD_GOTO;
                json_get_addr(args, "va", &cmd.va);
                if (cmd.va) scalpel_goto_va(sc, cmd.va);
            } else if (!strcmp(act, "select")) {
                cmd.kind = GUI_CMD_SELECT;
                json_get_addr(args, "va", &cmd.va);
                cmd.len = json_get_u64(args, "len", 1);
            } else if (!strcmp(act, "page")) {
                const char *pg = json_get_str(args, "page", "workspace");
                cmd.kind = GUI_CMD_PAGE;
                if (!strcmp(pg, "home")) cmd.ival = 0;
                else if (!strcmp(pg, "workspace")) cmd.ival = 1;
                else if (!strcmp(pg, "graph")) cmd.ival = 2;
                else if (!strcmp(pg, "deobf")) cmd.ival = 3;
                else if (!strcmp(pg, "intel") || !strcmp(pg, "pseudocode")) cmd.ival = 4;
                else if (!strcmp(pg, "agents") || !strcmp(pg, "chronicle")) cmd.ival = 5;
                else if (!strcmp(pg, "help")) cmd.ival = 6;
                else if (!strcmp(pg, "palette")) cmd.ival = 7;
                else if (!strcmp(pg, "settings")) cmd.ival = 8;
                else cmd.ival = (int)atoi(pg);
            } else if (!strcmp(act, "toast")) {
                cmd.kind = GUI_CMD_TOAST;
                snprintf(cmd.text, sizeof cmd.text, "%s", json_get_str(args, "text", ""));
                scalpel_set_status(sc, "%s", cmd.text);
            } else if (!strcmp(act, "toggle_entropy")) {
                cmd.kind = GUI_CMD_TOGGLE_ENTROPY; sc->show_entropy = !sc->show_entropy;
            } else if (!strcmp(act, "toggle_console")) {
                cmd.kind = GUI_CMD_TOGGLE_CONSOLE; sc->show_console = !sc->show_console;
            } else if (!strcmp(act, "toggle_patch")) {
                cmd.kind = GUI_CMD_TOGGLE_PATCH; sc->patch_mode = !sc->patch_mode;
            } else if (!strcmp(act, "theme")) {
                cmd.kind = GUI_CMD_THEME;
                snprintf(cmd.text, sizeof cmd.text, "%s", json_get_str(args, "text", "toggle"));
            }
            if (cmd.kind != GUI_CMD_NONE) collab_gui_push(&sc->collab, &cmd);
            jb_obj_open(&p); jb_kv_bool(&p, "ok", true); jb_kv_str(&p, "action", act); jb_obj_close(&p);
            mutated = true;
        }
    } else if (!strcmp(name, "emu_run_function")) {
        uint64_t va = 0, seed_va = 0;
        size_t off = 0;
        int max_steps = (int)json_get_i64(args, "max_steps", 512);
        const char *seed_text = json_get_str(args, "seed_text", "");
        uint64_t iargs[4] = {0, 0, 0, 0};
        bool has_args = false;
        EmuTrace tr;
        if (!parse_target_addr(sc, args, "va", "offset", "symbol", &va, &off)) va = sc->bin.entry;
        if (json_get_addr(args, "arg0", &iargs[0])) has_args = true;
        if (json_get_addr(args, "arg1", &iargs[1])) has_args = true;
        if (json_get_addr(args, "arg2", &iargs[2])) has_args = true;
        if (json_get_addr(args, "arg3", &iargs[3])) has_args = true;
        if (!va || !emu_run_ex(&sc->bin, va, max_steps, has_args ? iargs : NULL,
                               seed_text[0] ? (const uint8_t *)seed_text : NULL,
                               seed_text[0] ? strlen(seed_text) : 0,
                               &seed_va, NULL, NULL, &tr)) {
            is_err = true;
            jb_obj_open(&p);
            jb_kv_str(&p, "error", va ? tr.stop_reason : "target VA not mapped");
            jb_obj_close(&p);
        } else {
            jb_obj_open(&p);
            jb_kv_hex64(&p, "start_va", tr.start_va);
            jb_kv_hex64(&p, "final_pc", tr.final_pc);
            jb_kv_hex64(&p, "ret_val", tr.ret_val);
            if (seed_va) jb_kv_hex64(&p, "seed_va", seed_va);
            jb_kv_i64(&p, "steps_executed", tr.steps_executed);
            jb_kv_i64(&p, "unique_pcs", tr.unique_pcs);
            jb_kv_i64(&p, "patch_count", tr.npatches);
            jb_kv_str(&p, "stop_reason", tr.stop_reason);
            jb_kv_bool(&p, "hit_syscall", tr.hit_syscall);
            jb_kv_bool(&p, "hit_antidebug", tr.hit_antidebug);
            jb_kv_bool(&p, "self_modified", tr.self_modified);
            jb_key(&p, "calls"); jb_arr_open(&p);
            for (i = 0; i < tr.ncalls; i++) {
                jb_obj_open(&p);
                jb_kv_hex64(&p, "call_va", tr.calls[i].call_va);
                jb_kv_hex64(&p, "target_va", tr.calls[i].target_va);
                jb_kv_str(&p, "target", tr.calls[i].target_name);
                jb_kv_hex64(&p, "arg0", tr.calls[i].args[0]);
                jb_kv_hex64(&p, "arg1", tr.calls[i].args[1]);
                if (tr.calls[i].arg_str[0]) jb_kv_str(&p, "arg_str", tr.calls[i].arg_str);
                jb_kv_bool(&p, "is_syscall", tr.calls[i].is_syscall);
                jb_obj_close(&p);
            }
            jb_arr_close(&p);
            jb_key(&p, "runtime_buffers"); jb_arr_open(&p);
            for (i = 0; i < tr.nbufs; i++) {
                jb_obj_open(&p);
                jb_kv_hex64(&p, "va", tr.bufs[i].va);
                jb_kv_i64(&p, "len", tr.bufs[i].len);
                jb_kv_bool(&p, "is_string", tr.bufs[i].is_string);
                jb_kv_bool(&p, "modified_image", tr.bufs[i].in_code_or_data);
                jb_kv_str(&p, "preview", tr.bufs[i].preview);
                jb_obj_close(&p);
            }
            jb_arr_close(&p);
            jb_key(&p, "indirect_targets"); jb_arr_open(&p);
            for (i = 0; i < tr.nindirects; i++) {
                jb_obj_open(&p);
                jb_kv_hex64(&p, "from_va", tr.indirects[i].from_va);
                jb_kv_hex64(&p, "to_va", tr.indirects[i].to_va);
                jb_kv_bool(&p, "is_call", tr.indirects[i].is_call);
                jb_obj_close(&p);
            }
            jb_arr_close(&p);
            jb_obj_close(&p);
        }
    } else if (!strcmp(name, "swarm_run")) {
        bool restart = json_get_bool(args, "restart", false);
        bool run_all = json_get_bool(args, "run_to_completion", true);
        int ran = 0;
        if (restart) scalpel_swarm_restart(sc);
        if (run_all) ran = scalpel_swarm_run_all(sc);
        jb_obj_open(&p);
        jb_kv_str(&p, "phase", scalpel_swarm_phase_name(sc->swarm.phase));
        jb_kv_i64(&p, "steps_run", ran);
        jb_kv_i64(&p, "overall_risk", sc->swarm.overall_risk);
        jb_kv_str(&p, "runtime_fingerprint", sc->swarm.runtime_fp);
        jb_kv_str(&p, "summary", sc->swarm.summary[0] ? sc->swarm.summary : sc->swarm.activity);
        jb_kv_i64(&p, "total_findings", sc->collab.nfindings);
        jb_kv_i64(&p, "verified_findings", sc->swarm.verified_done);
        jb_kv_i64(&p, "attack_chains", sc->swarm.chains_done);
        jb_kv_i64(&p, "keys_found", sc->swarm.keys_done);
        jb_kv_i64(&p, "crypto_found", sc->swarm.crypto_done);
        jb_kv_i64(&p, "locks_found", sc->swarm.locks_done);
        jb_kv_i64(&p, "iocs_found", sc->swarm.iocs_done);
        jb_kv_i64(&p, "decoded_iocs", sc->swarm.decoded_iocs_done);
        jb_kv_i64(&p, "b64_decoded", sc->swarm.b64_decoded_done);
        jb_kv_i64(&p, "embedded_payloads", sc->swarm.embedded_done);
        jb_kv_i64(&p, "vulns_found", sc->swarm.vulns_done);
        jb_kv_i64(&p, "reachable_paths", sc->swarm.reachable_done);
        jb_kv_i64(&p, "dynamic_hits", sc->swarm.dynamic_done);
        jb_kv_i64(&p, "magic_constants", sc->swarm.magic_done);
        jb_kv_i64(&p, "fmt_vulns", sc->swarm.fmt_vulns_done);
        jb_kv_i64(&p, "int_ovf_allocs", sc->swarm.int_ovf_done);
        if (sc->swarm.overlay_size > 0) {
            jb_kv_u64(&p, "overlay_off", sc->swarm.overlay_off);
            jb_kv_u64(&p, "overlay_size", sc->swarm.overlay_size);
        }
        if (sc->swarm.import_hash[0]) jb_kv_str(&p, "import_hash", sc->swarm.import_hash);
        jb_kv_i64(&p, "functions_named", sc->swarm.renames_done);
        jb_kv_i64(&p, "comments_added", sc->swarm.comments_done);
        jb_key(&p, "chains"); jb_arr_open(&p);
        for (i = 0; i < sc->swarm.nchains; i++) {
            jb_obj_open(&p);
            jb_kv_str(&p, "name", sc->swarm.chains[i].name);
            jb_kv_i64(&p, "severity", sc->swarm.chains[i].severity);
            jb_kv_i64(&p, "confidence", sc->swarm.chains[i].confidence);
            jb_kv_hex64(&p, "anchor_va", sc->swarm.chains[i].anchor_va);
            jb_kv_str(&p, "evidence", sc->swarm.chains[i].evidence);
            jb_obj_close(&p);
        }
        jb_arr_close(&p);
        jb_kv_str(&p, "chronicle_head", sc->collab.chron.head_commit);
        jb_obj_close(&p);
        if (ran > 0) mutated = true;
    } else if (!strcmp(name, "find_call_paths")) {
        uint64_t from_va = 0, to_va = 0, path[16];
        size_t off = 0;
        int max_d = (int)json_get_i64(args, "max_depth", 8);
        int npath;
        if (!parse_target_addr(sc, args, "from_va", NULL, "from_symbol", &from_va, &off))
            from_va = sc->bin.entry;
        if (!parse_target_addr(sc, args, "to_va", NULL, "to_symbol", &to_va, &off)) {
            is_err = true;
            jb_obj_open(&p); jb_kv_str(&p, "error", "target to_va or to_symbol not found"); jb_obj_close(&p);
        } else {
            char pstr[256];
            npath = analysis_find_call_path(sc->xref_edges, sc->nxref_edges,
                                            sc->funcs, sc->nfuncs,
                                            from_va, to_va, max_d, path, 16);
            analysis_format_call_path(sc->funcs, sc->nfuncs, path, npath, pstr, sizeof pstr);
            jb_obj_open(&p);
            jb_kv_bool(&p, "reachable", npath > 0);
            jb_kv_i64(&p, "hops", npath > 0 ? npath - 1 : -1);
            jb_kv_hex64(&p, "from_va", from_va);
            jb_kv_hex64(&p, "to_va", to_va);
            jb_kv_str(&p, "path_text", pstr);
            jb_key(&p, "path"); jb_arr_open(&p);
            for (i = 0; i < npath; i++) {
                const BinFunction *fn = scalpel_function_at(sc, path[i]);
                jb_obj_open(&p);
                jb_kv_hex64(&p, "va", path[i]);
                jb_kv_str(&p, "name", fn ? fn->name : "");
                jb_obj_close(&p);
            }
            jb_arr_close(&p);
            jb_obj_close(&p);
        }
    } else if (!strcmp(name, "analyze_secrets_and_iocs")) {
        bool inc_deobf = json_get_bool(args, "include_deobf", true);
        int lim = (int)json_get_i64(args, "limit", 64);
        int count = 0;
        if (lim <= 0 || lim > 256) lim = 64;
        if (inc_deobf && !sc->deobf_ran) scalpel_run_deobf(sc);
        jb_obj_open(&p);
        jb_key(&p, "hits"); jb_arr_open(&p);
        for (i = 0; i < sc->nstrings && count < lim; i++) {
            const BinString *bs = &sc->strings[i];
            const char *cat = NULL, *kind = NULL;
            int sev = 0;
            bool is_key = false;
            char dec[192];
            bool is_b64 = false;
            if (scalpel_classify_secret_ioc(bs->text, &cat, &sev, &kind, &is_key)) {
                /* direct hit */
            } else {
                size_t sl = strlen(bs->text), k, pr = 0;
                uint8_t raw[192];
                size_t dn = (sl >= 12 && sl <= 180) ? deobf_decode_base64(bs->text, sl, raw, sizeof raw - 1) : 0;
                if (dn >= 8) {
                    for (k = 0; k < dn; k++) if (raw[k] >= 32 && raw[k] < 127) pr++;
                    if (pr * 10 >= dn * 9) {
                        raw[dn] = '\0';
                        if (scalpel_classify_secret_ioc((const char *)raw, &cat, &sev, &kind, &is_key)) {
                            snprintf(dec, sizeof dec, "%s", (const char *)raw);
                            is_b64 = true;
                        }
                    }
                }
            }
            if (cat) {
                XrefEdge xto[4];
                int nx = sc->nxref_edges > 0 ? analysis_xrefs_to(sc->xref_edges, sc->nxref_edges, bs->va, (uint64_t)bs->len, xto, 4) : 0;
                jb_obj_open(&p);
                jb_kv_str(&p, "source", is_b64 ? "base64" : "string");
                jb_kv_str(&p, "category", cat);
                jb_kv_str(&p, "kind", kind);
                jb_kv_i64(&p, "severity", sev);
                jb_kv_bool(&p, "is_key", is_key);
                jb_kv_hex64(&p, "va", bs->va);
                jb_kv_u64(&p, "off", (uint64_t)bs->off);
                jb_kv_str(&p, "value", is_b64 ? dec : bs->text);
                if (is_b64) jb_kv_str(&p, "encoded", bs->text);
                if (nx > 0) {
                    const BinFunction *rf = scalpel_function_at(sc, xto[0].from_va);
                    jb_kv_hex64(&p, "ref_va", xto[0].from_va);
                    if (rf) jb_kv_str(&p, "ref_func", rf->name);
                }
                jb_obj_close(&p);
                count++;
            }
        }
        if (inc_deobf) {
            for (i = 0; i < sc->deobf.nstrs && count < lim; i++) {
                const DecodedString *ds = &sc->deobf.strs[i];
                const char *cat = NULL, *kind = NULL;
                int sev = 0;
                bool is_key = false;
                if (scalpel_classify_secret_ioc(ds->text, &cat, &sev, &kind, &is_key)) {
                    jb_obj_open(&p);
                    jb_kv_str(&p, "source", "deobf");
                    jb_kv_str(&p, "category", cat);
                    jb_kv_str(&p, "kind", kind);
                    jb_kv_i64(&p, "severity", sev >= 3 ? sev : 3);
                    jb_kv_bool(&p, "is_key", is_key);
                    jb_kv_hex64(&p, "va", ds->va);
                    jb_kv_u64(&p, "off", (uint64_t)ds->off);
                    jb_kv_str(&p, "value", ds->text);
                    jb_obj_close(&p);
                    count++;
                }
            }
        }
        jb_arr_close(&p);
        jb_kv_i64(&p, "count", count);
        jb_obj_close(&p);
    } else if (!strcmp(name, "decode_data")) {
        const char *enc = json_get_str(args, "encoding", "base64");
        const char *lit = json_get_str(args, "data", "");
        const char *khex = json_get_str(args, "key_hex", "");
        uint8_t src[512], dst[512], key[64];
        size_t slen = 0, dlen = 0, klen = 0;
        if (lit[0]) {
            slen = strlen(lit);
            if (slen > sizeof src - 1) slen = sizeof src - 1;
            memcpy(src, lit, slen);
        } else {
            uint64_t va = 0; size_t off = 0;
            int len = (int)json_get_i64(args, "length", 64);
            if (len <= 0) len = 64;
            if (len > (int)sizeof src - 1) len = (int)sizeof src - 1;
            if (parse_target_addr(sc, args, "va", "offset", NULL, &va, &off) && off < sc->bin.len) {
                slen = sc->bin.len - off;
                if (slen > (size_t)len) slen = (size_t)len;
                memcpy(src, sc->bin.data + off, slen);
            }
        }
        if (khex[0]) {
            uint8_t mask[64];
            int kn = analysis_parse_masked_hex(khex, key, mask, (int)sizeof key);
            if (kn > 0) klen = (size_t)kn;
        }
        if (slen == 0) {
            is_err = true;
            jb_obj_open(&p); jb_kv_str(&p, "error", "provide data or valid va/offset"); jb_obj_close(&p);
        } else {
            char ascii[513], hexout[1025];
            size_t k;
            const char *cat = NULL, *kind = NULL;
            int sev = 0;
            bool is_key = false;
            if (!strcmp(enc, "base64")) {
                dlen = deobf_decode_base64((const char *)src, slen, dst, sizeof dst - 1);
            } else if (!strcmp(enc, "hex")) {
                dlen = deobf_decode_hex((const char *)src, slen, dst, sizeof dst - 1);
            } else if (!strcmp(enc, "url")) {
                dlen = deobf_decode_url((const char *)src, slen, dst, sizeof dst - 1);
            } else if (!strcmp(enc, "xor") && klen > 0) {
                deobf_decode_xor(src, slen, key, klen, dst);
                dlen = slen;
            } else if (!strcmp(enc, "add") && klen > 0) {
                deobf_decode_add(src, slen, key[0], dst);
                dlen = slen;
            } else {
                is_err = true;
                jb_obj_open(&p); jb_kv_str(&p, "error", "unsupported encoding or missing key_hex"); jb_obj_close(&p);
            }
            if (!is_err) {
                for (k = 0; k < dlen && k < sizeof ascii - 1; k++)
                    ascii[k] = (dst[k] >= 32 && dst[k] < 127) ? (char)dst[k] : '.';
                ascii[dlen < sizeof ascii - 1 ? dlen : sizeof ascii - 1] = '\0';
                for (k = 0; k < dlen && k * 2 + 2 < sizeof hexout; k++)
                    snprintf(hexout + k * 2, 3, "%02x", dst[k]);
                hexout[k * 2] = '\0';
                scalpel_classify_secret_ioc(ascii, &cat, &sev, &kind, &is_key);
                jb_obj_open(&p);
                jb_kv_str(&p, "encoding", enc);
                jb_kv_u64(&p, "decoded_len", (uint64_t)dlen);
                jb_kv_str(&p, "ascii", ascii);
                jb_kv_str(&p, "hex", hexout);
                if (cat) {
                    jb_kv_str(&p, "ioc_category", cat);
                    jb_kv_str(&p, "ioc_kind", kind);
                    jb_kv_i64(&p, "ioc_severity", sev);
                }
                jb_obj_close(&p);
            }
        }
    } else if (!strcmp(name, "find_vuln_sinks")) {
        bool reach_only = json_get_bool(args, "reachable_only", false);
        int lim = (int)json_get_i64(args, "limit", 64);
        int fi_i, count = 0;
        IntelCtx ic;
        if (lim <= 0 || lim > 256) lim = 64;
        scalpel_intel_ctx(sc, &ic);
        jb_obj_open(&p);
        jb_key(&p, "sinks"); jb_arr_open(&p);
        for (fi_i = 0; fi_i < sc->nfuncs && count < lim; fi_i++) {
            const BinFunction *fn = &sc->funcs[fi_i];
            XrefEdge edges[64];
            int ne = analysis_xrefs_from(sc->xref_edges, sc->nxref_edges, fn->addr,
                                         fn->size ? fn->size : 0x400, edges, 64), ei;
            for (ei = 0; ei < ne && ei < 64 && count < lim; ei++) {
                char cn[96], pstr[192];
                uint64_t path[12];
                const char *skind = NULL;
                int npath = 0;
                if (edges[ei].kind != XREF_CALL) continue;
                intel_resolve_name(&ic, edges[ei].to_va, cn, sizeof cn);
                if (ci_match(cn, "strcpy") || ci_match(cn, "strcat") || ci_match(cn, "sprintf") ||
                    !strcmp(cn, "gets") || !strcmp(cn, "_gets"))
                    skind = "unsafe_buffer";
                else if (ci_match(cn, "system") || ci_match(cn, "popen") || ci_match(cn, "execve") ||
                         ci_match(cn, "WinExec") || ci_match(cn, "ShellExecute"))
                    skind = "command_exec";
                else if (ci_match(cn, "VirtualAlloc") || ci_match(cn, "WriteProcessMemory") ||
                         ci_match(cn, "CreateRemoteThread") || ci_match(cn, "mprotect") ||
                         ci_match(cn, "NtMapViewOfSection") || ci_match(cn, "task_for_pid"))
                    skind = "injection_memory";
                if (!skind) continue;
                pstr[0] = '\0';
                if (sc->bin.entry) {
                    npath = analysis_find_call_path(sc->xref_edges, sc->nxref_edges,
                                                    sc->funcs, sc->nfuncs,
                                                    sc->bin.entry, fn->addr, 8, path, 12);
                    if (npath > 0) analysis_format_call_path(sc->funcs, sc->nfuncs, path, npath, pstr, sizeof pstr);
                }
                if (reach_only && npath <= 0) continue;
                jb_obj_open(&p);
                jb_kv_str(&p, "kind", skind);
                jb_kv_str(&p, "api", cn);
                jb_kv_hex64(&p, "call_va", edges[ei].from_va);
                jb_kv_hex64(&p, "func_va", fn->addr);
                jb_kv_str(&p, "func_name", fn->name);
                jb_kv_bool(&p, "reachable", npath > 0);
                if (pstr[0]) jb_kv_str(&p, "entry_path", pstr);
                jb_obj_close(&p);
                count++;
            }
        }
        jb_arr_close(&p);
        jb_kv_i64(&p, "count", count);
        jb_obj_close(&p);
    } else if (!strcmp(name, "get_workflow_report")) {
        bool run_idle = json_get_bool(args, "run_swarm_if_idle", true);
        if (run_idle && sc->swarm.phase != SWARM_DONE) {
            scalpel_swarm_run_all(sc);
            mutated = true;
        }
        jb_obj_open(&p);
        jb_kv_str(&p, "phase", scalpel_swarm_phase_name(sc->swarm.phase));
        jb_kv_str(&p, "runtime_fingerprint", sc->swarm.runtime_fp);
        jb_kv_i64(&p, "overall_risk", sc->swarm.overall_risk);
        jb_kv_str(&p, "summary", sc->swarm.summary[0] ? sc->swarm.summary : sc->swarm.activity);
        jb_key(&p, "triage"); emit_triage(sc, &p);
        jb_key(&p, "attack_chains"); jb_arr_open(&p);
        for (i = 0; i < sc->swarm.nchains; i++) {
            jb_obj_open(&p);
            jb_kv_str(&p, "name", sc->swarm.chains[i].name);
            jb_kv_i64(&p, "severity", sc->swarm.chains[i].severity);
            jb_kv_i64(&p, "confidence", sc->swarm.chains[i].confidence);
            jb_kv_hex64(&p, "anchor_va", sc->swarm.chains[i].anchor_va);
            jb_kv_str(&p, "evidence", sc->swarm.chains[i].evidence);
            jb_obj_close(&p);
        }
        jb_arr_close(&p);
        jb_key(&p, "verified_findings"); jb_arr_open(&p);
        for (i = 0; i < sc->collab.nfindings; i++) {
            const CollabFinding *fn = &sc->collab.findings[i];
            if (fn->status != FINDING_VERIFIED) continue;
            jb_obj_open(&p);
            jb_kv_i64(&p, "id", fn->id);
            jb_kv_hex64(&p, "va", fn->va);
            jb_kv_str(&p, "category", fn->category);
            jb_kv_i64(&p, "severity", fn->severity);
            jb_kv_i64(&p, "confidence", fn->confidence);
            jb_kv_str(&p, "title", fn->title);
            jb_kv_str(&p, "detail", fn->detail);
            jb_obj_close(&p);
        }
        jb_arr_close(&p);
        jb_key(&p, "recommended_next_steps"); jb_arr_open(&p);
        if (sc->swarm.chains_done > 0) jb_str(&p, "Decompile anchor functions of each synthesized attack chain.");
        if (sc->swarm.decoded_iocs_done > 0) jb_str(&p, "Inspect decoded/Base64/runtime IOCs and cross-reference callers.");
        if (sc->swarm.dynamic_done > 0) jb_str(&p, "Run emu_unpack_diff on unpacking stubs and commit on a Chronicle branch.");
        if (sc->swarm.vulns_done > 0) jb_str(&p, "Verify argument taint flow on reachable buffer/command sinks.");
        if (sc->swarm.nchains == 0 && sc->swarm.vulns_done == 0) jb_str(&p, "Inspect top_targets via decompile_function and get_xrefs.");
        jb_arr_close(&p);
        jb_obj_close(&p);
    } else if (!strcmp(name, "emu_unpack_diff")) {
        uint64_t va = 0, seed_va = 0;
        size_t off = 0;
        int max_steps = (int)json_get_i64(args, "max_steps", 512);
        const char *seed_text = json_get_str(args, "seed_text", "");
        const char *branch = json_get_str(args, "apply_on_branch", "");
        EmuTrace tr;
        if (!parse_target_addr(sc, args, "va", "offset", "symbol", &va, &off)) va = sc->bin.entry;
        if (!va || !emu_run_ex(&sc->bin, va, max_steps, NULL,
                               seed_text[0] ? (const uint8_t *)seed_text : NULL,
                               seed_text[0] ? strlen(seed_text) : 0,
                               &seed_va, NULL, NULL, &tr)) {
            is_err = true;
            jb_obj_open(&p); jb_kv_str(&p, "error", "emulation failed"); jb_obj_close(&p);
        } else {
            int applied = 0;
            bool branched = false;
            if (branch[0] && tr.npatches > 0) {
                char err[128];
                if (chron_create_branch(&sc->collab.chron, branch, "HEAD", "emulator", "dynamic unpack", err, sizeof err) &&
                    scalpel_chronicle_checkout(sc, branch, err, sizeof err)) {
                    branched = true;
                    for (i = 0; i < tr.npatches; i++) {
                        size_t poff = 0;
                        if (binary_va_to_off(&sc->bin, tr.patches[i].va, &poff) && poff < sc->bin.len) {
                            scalpel_patch_byte(sc, poff, tr.patches[i].val);
                            applied++;
                        }
                    }
                    scalpel_chronicle_commit(sc, "emulator", "dynamic", "apply sandbox unpack diff", NULL);
                    mutated = true;
                }
            }
            jb_obj_open(&p);
            jb_kv_hex64(&p, "start_va", tr.start_va);
            jb_kv_i64(&p, "steps_executed", tr.steps_executed);
            jb_kv_bool(&p, "self_modified", tr.self_modified);
            jb_kv_i64(&p, "diff_bytes", tr.npatches);
            if (branched) {
                jb_kv_str(&p, "applied_branch", branch);
                jb_kv_i64(&p, "applied_bytes", applied);
            }
            jb_key(&p, "patches"); jb_arr_open(&p);
            for (i = 0; i < tr.npatches; i++) {
                size_t poff = 0;
                binary_va_to_off(&sc->bin, tr.patches[i].va, &poff);
                jb_obj_open(&p);
                jb_kv_hex64(&p, "va", tr.patches[i].va);
                jb_kv_u64(&p, "off", (uint64_t)poff);
                jb_kv_u64(&p, "orig", tr.patches[i].orig);
                jb_kv_u64(&p, "val", tr.patches[i].val);
                jb_obj_close(&p);
            }
            jb_arr_close(&p);
            jb_obj_close(&p);
        }
    } else if (!strcmp(name, "inspect_function_deep")) {
        uint64_t va = 0;
        size_t off = 0;
        const BinFunction *fn = NULL;
        bool do_emu = json_get_bool(args, "emulate", false);
        const char *seed_text = json_get_str(args, "seed_text", "");
        if (!parse_target_addr(sc, args, "va", "offset", "symbol", &va, &off)) va = sc->bin.entry;
        fn = scalpel_function_at(sc, va);
        if (!fn) {
            is_err = true;
            jb_obj_open(&p); jb_kv_str(&p, "error", "function not found at target"); jb_obj_close(&p);
        } else {
            IntelCtx ic;
            FuncIntel fi;
            uint64_t path[16];
            char pstr[256], caps[160];
            char *pseudo = (char *)malloc(32768);
            int npath = 0, k;
            scalpel_intel_ctx(sc, &ic);
            intel_analyze_func(&ic, fn, &fi);
            intel_format_caps(fi.caps, caps, sizeof caps);
            if (pseudo) intel_decompile_func(&ic, fn, pseudo, 32768);
            if (sc->bin.entry) {
                npath = analysis_find_call_path(sc->xref_edges, sc->nxref_edges,
                                                sc->funcs, sc->nfuncs,
                                                sc->bin.entry, fn->addr, 8, path, 16);
                analysis_format_call_path(sc->funcs, sc->nfuncs, path, npath, pstr, sizeof pstr);
            } else pstr[0] = '\0';

            jb_obj_open(&p);
            jb_kv_hex64(&p, "va", fn->addr);
            jb_kv_u64(&p, "off", (uint64_t)fn->off);
            jb_kv_u64(&p, "size", fn->size);
            jb_kv_str(&p, "name", fi.name);
            if (fi.proto[0]) jb_kv_str(&p, "prototype", fi.proto);
            jb_kv_str(&p, "capabilities", caps);
            jb_kv_i64(&p, "risk_score", fi.risk_score);
            jb_kv_i64(&p, "complexity", fi.complexity);
            jb_kv_i64(&p, "blocks", fi.nblocks);
            jb_kv_i64(&p, "loops", fi.nloops);
            jb_kv_i64(&p, "stack_frame", fi.stack_frame);
            jb_kv_i64(&p, "inferred_args", fi.inferred_args);
            jb_kv_bool(&p, "reachable_from_entry", npath > 0);
            if (pstr[0]) jb_kv_str(&p, "entry_path", pstr);
            jb_key(&p, "callers"); jb_arr_open(&p);
            for (k = 0; k < fi.ncallers; k++) {
                char cn[96]; intel_resolve_name(&ic, fi.callers[k], cn, sizeof cn);
                jb_obj_open(&p); jb_kv_hex64(&p, "va", fi.callers[k]); jb_kv_str(&p, "name", cn); jb_obj_close(&p);
            }
            jb_arr_close(&p);
            jb_key(&p, "callees"); jb_arr_open(&p);
            for (k = 0; k < fi.ncallees; k++) {
                char cn[96]; intel_resolve_name(&ic, fi.callees[k], cn, sizeof cn);
                jb_obj_open(&p); jb_kv_hex64(&p, "va", fi.callees[k]); jb_kv_str(&p, "name", cn); jb_obj_close(&p);
            }
            jb_arr_close(&p);
            jb_key(&p, "strings"); jb_arr_open(&p);
            for (k = 0; k < fi.nstrs; k++) jb_str(&p, sc->strings[fi.str_idx[k]].text);
            jb_arr_close(&p);
            jb_key(&p, "findings"); jb_arr_open(&p);
            for (k = 0; k < sc->collab.nfindings; k++) {
                const CollabFinding *cf = &sc->collab.findings[k];
                if (cf->va >= fn->addr && cf->va - fn->addr < (fn->size ? fn->size : 0x400)) {
                    jb_obj_open(&p);
                    jb_kv_i64(&p, "id", cf->id);
                    jb_kv_str(&p, "category", cf->category);
                    jb_kv_i64(&p, "severity", cf->severity);
                    jb_kv_str(&p, "title", cf->title);
                    jb_obj_close(&p);
                }
            }
            jb_arr_close(&p);
            jb_kv_str(&p, "pseudocode", pseudo ? pseudo : "");
            if (do_emu) {
                EmuTrace tr;
                uint64_t sva = 0;
                if (emu_run_ex(&sc->bin, fn->addr, 256, NULL,
                               seed_text[0] ? (const uint8_t *)seed_text : NULL,
                               seed_text[0] ? strlen(seed_text) : 0,
                               &sva, NULL, NULL, &tr)) {
                    jb_key(&p, "emulation");
                    jb_obj_open(&p);
                    jb_kv_i64(&p, "steps", tr.steps_executed);
                    jb_kv_i64(&p, "unique_pcs", tr.unique_pcs);
                    jb_kv_hex64(&p, "ret_val", tr.ret_val);
                    jb_kv_bool(&p, "self_modified", tr.self_modified);
                    jb_kv_bool(&p, "hit_antidebug", tr.hit_antidebug);
                    jb_kv_i64(&p, "patch_count", tr.npatches);
                    jb_kv_str(&p, "stop_reason", tr.stop_reason);
                    jb_obj_close(&p);
                }
            }
            jb_obj_close(&p);
            free(pseudo);
        }
    } else if (!strcmp(name, "find_magic_constants")) {
        int lim = (int)json_get_i64(args, "limit", 64);
        IntelCtx ic;
        MagicConstHit hits[128];
        int nh;
        if (lim <= 0 || lim > 128) lim = 64;
        scalpel_intel_ctx(sc, &ic);
        nh = intel_scan_magic_constants(&ic, hits, lim);
        jb_obj_open(&p);
        jb_kv_i64(&p, "count", nh);
        jb_key(&p, "constants"); jb_arr_open(&p);
        for (i = 0; i < nh; i++) {
            jb_obj_open(&p);
            jb_kv_hex64(&p, "value", hits[i].value);
            jb_kv_str(&p, "name", hits[i].name);
            jb_kv_str(&p, "category", hits[i].category);
            jb_kv_u64(&p, "off", (uint64_t)hits[i].off);
            jb_kv_hex64(&p, "va", hits[i].va);
            jb_kv_bool(&p, "in_code", hits[i].in_code);
            if (hits[i].func_va) jb_kv_hex64(&p, "func_va", hits[i].func_va);
            jb_obj_close(&p);
        }
        jb_arr_close(&p);
        jb_obj_close(&p);
    } else if (!strcmp(name, "diff_binary_regions")) {
        uint64_t va_a = 0, va_b = 0;
        size_t off_a = 0, off_b = 0;
        int len = (int)json_get_i64(args, "length", 64);
        bool ok_a = parse_target_addr(sc, args, "va_a", "off_a", NULL, &va_a, &off_a);
        bool ok_b = parse_target_addr(sc, args, "va_b", "off_b", NULL, &va_b, &off_b);
        if (len <= 0) len = 64;
        if (len > 4096) len = 4096;
        if (!ok_a || !ok_b || off_a >= sc->bin.len || off_b >= sc->bin.len) {
            is_err = true;
            jb_obj_open(&p); jb_kv_str(&p, "error", "invalid va_a/off_a or va_b/off_b"); jb_obj_close(&p);
        } else {
            size_t avail = sc->bin.len - off_a;
            size_t n = (size_t)len, k;
            int diffs = 0;
            bool same_xor = true;
            uint8_t xkey = 0;
            if (sc->bin.len - off_b < avail) avail = sc->bin.len - off_b;
            if (n > avail) n = avail;
            if (n > 0) xkey = (uint8_t)(sc->bin.data[off_a] ^ sc->bin.data[off_b]);
            for (k = 0; k < n; k++) {
                uint8_t a = sc->bin.data[off_a + k], b = sc->bin.data[off_b + k];
                if (a != b) diffs++;
                if ((uint8_t)(a ^ b) != xkey) same_xor = false;
            }
            jb_obj_open(&p);
            jb_kv_u64(&p, "length", (uint64_t)n);
            jb_kv_i64(&p, "diff_bytes", diffs);
            jb_kv_dbl(&p, "entropy_a", shannon_entropy(sc->bin.data + off_a, n));
            jb_kv_dbl(&p, "entropy_b", shannon_entropy(sc->bin.data + off_b, n));
            if (same_xor && xkey != 0) jb_kv_hex64(&p, "constant_xor_key", xkey);
            jb_key(&p, "first_diffs"); jb_arr_open(&p);
            {
                int emitted = 0;
                for (k = 0; k < n && diffs > 0 && emitted < 32; k++) {
                    if (sc->bin.data[off_a + k] != sc->bin.data[off_b + k]) {
                        jb_obj_open(&p);
                        jb_kv_u64(&p, "rel_off", (uint64_t)k);
                        jb_kv_u64(&p, "a", sc->bin.data[off_a + k]);
                        jb_kv_u64(&p, "b", sc->bin.data[off_b + k]);
                        jb_obj_close(&p);
                        emitted++;
                    }
                }
            }
            jb_arr_close(&p);
            jb_obj_close(&p);
        }
    } else if (!strcmp(name, "trace_data_xrefs_recursive")) {
        uint64_t va = 0, span = json_get_u64(args, "span", 1);
        int max_d = (int)json_get_i64(args, "max_depth", 3);
        int lim = (int)json_get_i64(args, "limit", 64);
        IntelCtx ic;
        DataXrefHop hops[128];
        int nh;
        if (!json_get_addr(args, "va", &va) || !va) {
            is_err = true;
            jb_obj_open(&p); jb_kv_str(&p, "error", "va required"); jb_obj_close(&p);
        } else {
            if (lim <= 0 || lim > 128) lim = 64;
            scalpel_intel_ctx(sc, &ic);
            nh = intel_trace_data_xrefs(&ic, va, span ? span : 1, max_d, hops, lim);
            jb_obj_open(&p);
            jb_kv_hex64(&p, "data_va", va);
            jb_kv_i64(&p, "count", nh);
            jb_key(&p, "hops"); jb_arr_open(&p);
            for (i = 0; i < nh; i++) {
                char fn_name[96];
                fn_name[0] = '\0';
                if (hops[i].func_va) intel_resolve_name(&ic, hops[i].func_va, fn_name, sizeof fn_name);
                jb_obj_open(&p);
                jb_kv_i64(&p, "depth", hops[i].depth);
                jb_kv_hex64(&p, "target_va", hops[i].data_va);
                jb_kv_hex64(&p, "ref_va", hops[i].ref_va);
                jb_kv_hex64(&p, "func_va", hops[i].func_va);
                if (fn_name[0]) jb_kv_str(&p, "func_name", fn_name);
                jb_obj_close(&p);
            }
            jb_arr_close(&p);
            jb_obj_close(&p);
        }
    } else if (!strcmp(name, "batch_annotate")) {
        const char *author = json_get_str(args, "author", "agent");
        const char *cmsg = json_get_str(args, "commit_message", "");
        const JsonVal *arr;
        int rn_ok = 0, cm_ok = 0, pr_ok = 0, fn_ok = 0;
        arr = json_obj_get(args, "renames");
        if (arr && arr->type == JSON_ARR) {
            for (i = 0; i < arr->u.arr.count; i++) {
                uint64_t va = 0;
                const char *nm = json_get_str(arr->u.arr.items[i], "name", "");
                if (json_get_addr(arr->u.arr.items[i], "va", &va) && nm[0] &&
                    !collab_find_conflict_lock(&sc->collab, author, va, va + 1) &&
                    scalpel_rename(sc, va, nm, author)) rn_ok++;
            }
        }
        arr = json_obj_get(args, "comments");
        if (arr && arr->type == JSON_ARR) {
            for (i = 0; i < arr->u.arr.count; i++) {
                uint64_t va = 0;
                const char *tx = json_get_str(arr->u.arr.items[i], "text", "");
                if (json_get_addr(arr->u.arr.items[i], "va", &va) &&
                    scalpel_set_comment(sc, va, tx, author)) cm_ok++;
            }
        }
        arr = json_obj_get(args, "protos");
        if (arr && arr->type == JSON_ARR) {
            for (i = 0; i < arr->u.arr.count; i++) {
                uint64_t va = 0;
                const char *sg = json_get_str(arr->u.arr.items[i], "signature", "");
                if (json_get_addr(arr->u.arr.items[i], "va", &va) && sg[0] &&
                    scalpel_set_proto(sc, va, sg, author)) pr_ok++;
            }
        }
        arr = json_obj_get(args, "findings");
        if (arr && arr->type == JSON_ARR) {
            for (i = 0; i < arr->u.arr.count; i++) {
                const JsonVal *o = arr->u.arr.items[i];
                uint64_t va = 0;
                const char *tt = json_get_str(o, "title", "");
                json_get_addr(o, "va", &va);
                if (tt[0] && collab_finding_add(&sc->collab, va, json_get_u64(o, "len", 0),
                                                json_get_str(o, "category", "note"),
                                                parse_severity_str(json_get_str(o, "severity", "info"), 0),
                                                (int)json_get_i64(o, "confidence", 75),
                                                tt, json_get_str(o, "detail", ""), author))
                    fn_ok++;
            }
        }
        if (cmsg[0]) scalpel_chronicle_commit(sc, author, "agent", cmsg, NULL);
        jb_obj_open(&p);
        jb_kv_i64(&p, "renames_applied", rn_ok);
        jb_kv_i64(&p, "comments_applied", cm_ok);
        jb_kv_i64(&p, "protos_applied", pr_ok);
        jb_kv_i64(&p, "findings_added", fn_ok);
        if (cmsg[0]) jb_kv_str(&p, "chronicle_head", sc->collab.chron.head_commit);
        jb_obj_close(&p);
        mutated = (rn_ok + cm_ok + pr_ok + fn_ok) > 0 || cmsg[0] != '\0';
    } else if (!strcmp(name, "auto_analyze_overlay")) {
        IntelCtx ic;
        BinaryTriage tr;
        scalpel_intel_ctx(sc, &ic);
        intel_triage(&ic, &tr);
        jb_obj_open(&p);
        jb_kv_bool(&p, "has_overlay", tr.overlay_size > 0);
        jb_kv_u64(&p, "overlay_off", tr.overlay_off);
        jb_kv_u64(&p, "overlay_size", tr.overlay_size);
        jb_kv_dbl(&p, "overlay_entropy", tr.overlay_entropy);
        if (tr.overlay_size > 0 && tr.overlay_off < (uint64_t)sc->bin.len) {
            size_t ov = (size_t)tr.overlay_off;
            size_t pl = (size_t)(tr.overlay_size < 64 ? tr.overlay_size : 64);
            char hx[129], asc[65];
            size_t k;
            const char *magic = "unknown";
            const uint8_t *d = sc->bin.data + ov;
            if (pl >= 4 && d[0] == 'P' && d[1] == 'K' && d[2] == 3 && d[3] == 4) magic = "ZIP/JAR/APK";
            else if (pl >= 4 && d[0] == 0x7f && d[1] == 'E' && d[2] == 'L' && d[3] == 'F') magic = "ELF";
            else if (pl >= 2 && d[0] == 'M' && d[1] == 'Z') magic = "PE/MZ";
            else if (pl >= 3 && d[0] == 0x1f && d[1] == 0x8b && d[2] == 0x08) magic = "GZIP";
            else if (pl >= 5 && !memcmp(d, "%PDF-", 5)) magic = "PDF";
            else if (pl >= 8 && !memcmp(d, "SQLite ", 7)) magic = "SQLite";
            else if (pl >= 4 && !memcmp(d, "MEI\x0c", 4)) magic = "PyInstaller";
            for (k = 0; k < pl; k++) {
                snprintf(hx + k * 2, 3, "%02x", d[k]);
                asc[k] = (d[k] >= 32 && d[k] < 127) ? (char)d[k] : '.';
            }
            hx[pl * 2] = '\0';
            asc[pl] = '\0';
            jb_kv_str(&p, "magic_hint", magic);
            jb_kv_str(&p, "head_hex", hx);
            jb_kv_str(&p, "head_ascii", asc);
        }
        jb_obj_close(&p);
        is_err = true;
        jb_obj_open(&p);
        jb_kv_str(&p, "error", "unknown tool");
        jb_kv_str(&p, "tool", name);
        jb_obj_close(&p);
    }

    if (mutated && sc->collab.session_path[0])
        collab_session_save(&sc->collab);

    tool_wrap_json(out, id, &p, is_err);
    jb_free(&p);
}

/* ---------------- resources & prompts ---------------- */
static void handle_resources_list(const JsonVal *id, JsonBuf *out) {
    static const struct { const char *uri, *name, *desc, *mime; } RES[] = {
        { "scalpel://binary/info",      "Binary Info",      "Binary metadata, sections/functions counts, entropy, Chronicle HEAD", "application/json" },
        { "scalpel://binary/triage",    "Security Triage",  "Automated security posture, mitigations, and priority target ranking", "application/json" },
        { "scalpel://collab/state",     "Swarm State",      "Live multi-agent roster, locks, task/finding counts, Chronicle summary", "application/json" },
        { "scalpel://collab/report",    "RE Report (MD)",   "Full Markdown reverse-engineering report with all agent findings", "text/markdown" },
        { "scalpel://chronicle/status", "Chronicle Status", "Chronicle spacetime VCS active branch, HEAD, Lamport clock, dirty diff", "application/json" },
        { "scalpel://chronicle/bundle", "Chronicle Bundle", "Self-contained Chronicle DAG bundle JSON for cross-space sync", "application/json" }
    };
    size_t i;
    rpc_ok_begin(out, id);
    jb_obj_open(out);
    jb_key(out, "resources"); jb_arr_open(out);
    for (i = 0; i < sizeof RES / sizeof RES[0]; i++) {
        jb_obj_open(out);
        jb_kv_str(out, "uri", RES[i].uri);
        jb_kv_str(out, "name", RES[i].name);
        jb_kv_str(out, "description", RES[i].desc);
        jb_kv_str(out, "mimeType", RES[i].mime);
        jb_obj_close(out);
    }
    jb_arr_close(out);
    jb_obj_close(out);
    jb_obj_close(out);
}

static void handle_resource_templates_list(const JsonVal *id, JsonBuf *out) {
    rpc_ok_begin(out, id);
    jb_obj_open(out);
    jb_key(out, "resourceTemplates"); jb_arr_open(out);
    jb_obj_open(out);
    jb_kv_str(out, "uriTemplate", "scalpel://function/{va}/pseudocode");
    jb_kv_str(out, "name", "Function Pseudocode");
    jb_kv_str(out, "description", "Structured C-like pseudocode for a function VA");
    jb_kv_str(out, "mimeType", "text/plain");
    jb_obj_close(out);
    jb_arr_close(out);
    jb_obj_close(out);
    jb_obj_close(out);
}

static void handle_resources_read(ScalpelState *sc, const JsonVal *id, const JsonVal *params, JsonBuf *out) {
    const char *uri = json_get_str(params, "uri", "");
    JsonBuf p;
    const char *mime = "application/json";
    jb_init(&p);

    if (!strcmp(uri, "scalpel://binary/info")) emit_binary_info(sc, &p);
    else if (!strcmp(uri, "scalpel://binary/triage")) emit_triage(sc, &p);
    else if (!strcmp(uri, "scalpel://collab/state")) emit_collab_state(sc, &p);
    else if (!strcmp(uri, "scalpel://chronicle/status")) emit_chronicle_status(sc, &p);
    else if (!strcmp(uri, "scalpel://chronicle/bundle")) chron_export_bundle_json(&sc->collab.chron, &p);
    else if (!strcmp(uri, "scalpel://collab/report")) {
        IntelCtx ic; BinaryTriage tr;
        char *md = (char *)malloc(131072);
        mime = "text/markdown";
        scalpel_intel_ctx(sc, &ic); intel_triage(&ic, &tr);
        if (md) collab_export_report_md(&sc->collab, &sc->bin, &tr, &sc->deobf, sc->deobf_ran, md, 131072);
        rpc_ok_begin(out, id);
        jb_obj_open(out);
        jb_key(out, "contents"); jb_arr_open(out);
        jb_obj_open(out); jb_kv_str(out, "uri", uri); jb_kv_str(out, "mimeType", mime); jb_kv_str(out, "text", md ? md : ""); jb_obj_close(out);
        jb_arr_close(out); jb_obj_close(out); jb_obj_close(out);
        free(md); jb_free(&p);
        return;
    } else if (!strncmp(uri, "scalpel://function/", 19)) {
        uint64_t va = strtoull(uri + 19, NULL, 0);
        const BinFunction *fn = scalpel_function_at(sc, va);
        IntelCtx ic;
        char *code = (char *)malloc(65536);
        scalpel_intel_ctx(sc, &ic);
        if (fn && code) intel_decompile_func(&ic, fn, code, 65536);
        rpc_ok_begin(out, id);
        jb_obj_open(out);
        jb_key(out, "contents"); jb_arr_open(out);
        jb_obj_open(out); jb_kv_str(out, "uri", uri); jb_kv_str(out, "mimeType", "text/plain");
        jb_kv_str(out, "text", (fn && code) ? code : "/* function not found */");
        jb_obj_close(out);
        jb_arr_close(out); jb_obj_close(out); jb_obj_close(out);
        free(code); jb_free(&p);
        return;
    } else {
        jb_free(&p);
        rpc_err(out, id, -32602, "unknown resource URI");
        return;
    }

    rpc_ok_begin(out, id);
    jb_obj_open(out);
    jb_key(out, "contents"); jb_arr_open(out);
    jb_obj_open(out);
    jb_kv_str(out, "uri", uri);
    jb_kv_str(out, "mimeType", mime);
    jb_kv_str(out, "text", jb_str_data(&p));
    jb_obj_close(out);
    jb_arr_close(out);
    jb_obj_close(out);
    jb_obj_close(out);
    jb_free(&p);
}

static void handle_prompts_list(const JsonVal *id, JsonBuf *out) {
    static const struct { const char *name, *desc; } PR[] = {
        { "triage-binary", "Systematic automated security and obfuscation triage workflow." },
        { "analyze-function", "Deep function reverse-engineering: decompile, inspect xrefs, rename, comment, and record findings." },
        { "deobfuscate-binary", "Recover stack strings, XOR decoders, API hashes, and unflatten control flow." },
        { "multi-agent-coordinate", "Lead coordinator workflow using Task Board, Locks, Message Bus, and Chronicle branching/merging." },
        { "multi-agent-worker", "Specialist worker workflow for parallel collaborative RE using Chronicle timelines and peer review." },
        { "hunt-secrets-and-crypto", "Automatically discover keys, tokens, Base64/XOR hidden IOCs, crypto constants, locks, and embedded payloads." },
        { "trace-attack-surface", "Enumerate reachable vulnerability sinks from entry, trace call chains, and prioritize high-risk functions." },
        { "dynamic-unpack-and-diff", "Safely emulate suspicious stubs/functions, extract runtime unpack diffs onto a Chronicle branch, and re-analyze." },
        { "audit-vulnerabilities", "Deep security audit combining triage mitigations, swarm chains, pseudocode review, and peer-verified findings." },
        { "reverse-crypto-routine", "Locate crypto/hash tables and magic constants, trace referencing functions, decompile & emulate key schedules." },
        { "inspect-overlay-and-payloads", "Detect trailing overlays, carved payloads, embedded configs, and extract unpack diffs cleanly." }
    };
    size_t i;
    rpc_ok_begin(out, id);
    jb_obj_open(out);
    jb_key(out, "prompts"); jb_arr_open(out);
    for (i = 0; i < sizeof PR / sizeof PR[0]; i++) {
        jb_obj_open(out);
        jb_kv_str(out, "name", PR[i].name);
        jb_kv_str(out, "description", PR[i].desc);
        jb_obj_close(out);
    }
    jb_arr_close(out);
    jb_obj_close(out);
    jb_obj_close(out);
}

static void handle_prompts_get(const JsonVal *id, const JsonVal *params, JsonBuf *out) {
    const char *name = json_get_str(params, "name", "");
    const char *text = NULL;
    if (!strcmp(name, "triage-binary"))
        text = "1) Call binary_info and triage_report. 2) Call run_deobfuscation and get_deobf_findings. "
               "3) Inspect top_targets via decompile_function and get_xrefs. 4) Record structured findings via finding_add and commit a Chronicle checkpoint.";
    else if (!strcmp(name, "analyze-function"))
        text = "1) Call decompile_function and get_xrefs(direction='both'). 2) Call disassemble on critical blocks. "
               "3) Rename the function (rename_symbol), set_prototype, and add key inline comments (set_comment). "
               "4) Submit verified behavior or vulnerability hypotheses via finding_add and commit to Chronicle.";
    else if (!strcmp(name, "deobfuscate-binary"))
        text = "1) Call run_deobfuscation and get_deobf_findings. 2) Fork a Chronicle timeline ('deobf/stage1') via chronicle_branch + chronicle_checkout. "
               "3) Patch decoded strings or NOP junk/anti-debug checks via patch_bytes, verify via disassemble/decompile_function, commit, and merge back to main.";
    else if (!strcmp(name, "multi-agent-coordinate"))
        text = "You are the Scalpel Swarm Coordinator. 1) Register via agent_register(role='coordinator'). "
               "2) Run triage_report and task_auto_plan to populate the shared Task Board. "
               "3) Broadcast assignments via message_send to specialist agents ('@deobf', '@crypto', '@vuln', '@verifier'). "
               "4) Have specialists fork isolated Chronicle timelines for speculative patches, review each other's findings via finding_review, "
               "merge timelines with chronicle_merge, tag a milestone with chronicle_tag, and produce the final export_report.";
    else if (!strcmp(name, "multi-agent-worker"))
        text = "You are a Scalpel Specialist Agent. 1) Register via agent_register with a unique agent_id and role. "
               "2) Check task_list(status='open') and message_read. Claim a task via task_claim(auto_lock=true). "
               "3) For speculative patches, fork a Chronicle branch via chronicle_branch + chronicle_checkout. "
               "4) Decompile, annotate (rename_symbol/set_comment/set_prototype), add findings (finding_add), commit with chronicle_commit, "
               "update task_update(status='review', handoff_to='@verifier'), and message the swarm.";
    else if (!strcmp(name, "hunt-secrets-and-crypto"))
        text = "1) Call swarm_run(run_to_completion=true) and analyze_secrets_and_iocs(include_deobf=true). "
               "2) Use decode_data on suspicious Base64/XOR/ADD blobs. 3) Follow ref_va/ref_func with decompile_function and get_xrefs. "
               "4) Record verified keys/endpoints via finding_add and commit to Chronicle.";
    else if (!strcmp(name, "trace-attack-surface"))
        text = "1) Call triage_report to inspect mitigations (NX/PIE/Canary/RELRO/Fortify/CET/entry_anomaly). "
               "2) Call find_vuln_sinks(reachable_only=true). 3) Trace full chains via find_call_paths and decompile each hop. "
               "4) Assess exploitability, annotate assumptions, and export get_workflow_report.";
    else if (!strcmp(name, "dynamic-unpack-and-diff"))
        text = "1) Run emu_run_function on entry or suspected decoder stubs (pass seed_text if parser/check). "
               "2) Inspect runtime_buffers, indirect_targets, and patch_count. "
               "3) Run emu_unpack_diff(apply_on_branch='dyn/unpacked') to snapshot decrypted bytes safely off main, then re-decompile & diff.";
    else if (!strcmp(name, "audit-vulnerabilities"))
        text = "1) Call get_workflow_report(run_swarm_if_idle=true). 2) Cross-check every attack_chain anchor function via decompile_function. "
               "3) Verify or dispute hypotheses via finding_review with exact evidence. 4) Commit Chronicle milestone tag and export_report.";
    else if (!strcmp(name, "reverse-crypto-routine"))
        text = "1) Call find_magic_constants and analyze_secrets_and_iocs. 2) Trace references with trace_data_xrefs_recursive. "
               "3) Call inspect_function_deep(emulate=true) on each crypto anchor. 4) Label keys/IVs and routines with batch_annotate + commit.";
    else if (!strcmp(name, "inspect-overlay-and-payloads"))
        text = "1) Call auto_analyze_overlay and triage_report. 2) Inspect high-entropy regions via read_bytes/diff_binary_regions. "
               "3) Test Base64/hex/URL/XOR decoding via decode_data. 4) Record carved payload offsets & Chronicle checkpoint.";
    else {
        rpc_err(out, id, -32602, "unknown prompt");
        return;
    }
    rpc_ok_begin(out, id);
    jb_obj_open(out);
    jb_kv_str(out, "description", name);
    jb_key(out, "messages"); jb_arr_open(out);
    jb_obj_open(out);
    jb_kv_str(out, "role", "user");
    jb_key(out, "content");
    jb_obj_open(out);
    jb_kv_str(out, "type", "text");
    jb_kv_str(out, "text", text);
    jb_obj_close(out);
    jb_obj_close(out);
    jb_arr_close(out);
    jb_obj_close(out);
    jb_obj_close(out);
}

/* ---------------- top-level JSON-RPC router ---------------- */
bool mcp_handle_json(ScalpelState *sc, const char *req_json, size_t req_len,
                     JsonBuf *out_resp) {
    char err[128];
    JsonVal *req;
    const JsonVal *id, *params;
    const char *method;
    if (!sc || !out_resp) return false;
    req = json_parse(req_json, req_len, err, sizeof err);
    if (!req || req->type != JSON_OBJ) {
        json_free(req);
        rpc_err(out_resp, NULL, -32700, "Parse error");
        return true;
    }
    id = json_obj_get(req, "id");
    method = json_get_str(req, "method", "");
    params = json_obj_get(req, "params");

    /* Notifications have no "id" and must produce no response */
    if (!id) {
        json_free(req);
        return false;
    }

    if (!strcmp(method, "initialize")) {
        const char *cli_ver = json_get_str(params, "protocolVersion", MCP_PROTO_VERSION);
        rpc_ok_begin(out_resp, id);
        jb_obj_open(out_resp);
        jb_kv_str(out_resp, "protocolVersion", cli_ver[0] ? cli_ver : MCP_PROTO_VERSION);
        jb_key(out_resp, "capabilities");
        jb_obj_open(out_resp);
        jb_key(out_resp, "tools");     jb_obj_open(out_resp); jb_kv_bool(out_resp, "listChanged", true); jb_obj_close(out_resp);
        jb_key(out_resp, "resources"); jb_obj_open(out_resp); jb_kv_bool(out_resp, "listChanged", true); jb_obj_close(out_resp);
        jb_key(out_resp, "prompts");   jb_obj_open(out_resp); jb_kv_bool(out_resp, "listChanged", false); jb_obj_close(out_resp);
        jb_key(out_resp, "logging");   jb_obj_open(out_resp); jb_obj_close(out_resp);
        jb_obj_close(out_resp);
        jb_key(out_resp, "serverInfo");
        jb_obj_open(out_resp);
        jb_kv_str(out_resp, "name", MCP_SERVER_NAME);
        jb_kv_str(out_resp, "version", MCP_SERVER_VERSION);
        jb_obj_close(out_resp);
        jb_kv_str(out_resp, "instructions",
                  "Scalpel RE + Multi-Agent + Chronicle MCP Server. Use triage_report, decompile_function, "
                  "get_xrefs, deobfuscation tools, multi-agent coordination (agent_register/task_*/claim_lock/finding_*/message_*), "
                  "and Chronicle spacetime VCS (chronicle_commit/branch/checkout/diff/merge/export_bundle/import_bundle).");
        jb_obj_close(out_resp);
        jb_obj_close(out_resp);
    } else if (!strcmp(method, "ping") || !strcmp(method, "logging/setLevel")) {
        rpc_ok_begin(out_resp, id);
        jb_obj_open(out_resp);
        jb_obj_close(out_resp);
        jb_obj_close(out_resp);
    } else if (!strcmp(method, "tools/list")) {
        size_t i;
        rpc_ok_begin(out_resp, id);
        jb_obj_open(out_resp);
        jb_key(out_resp, "tools"); jb_arr_open(out_resp);
        for (i = 0; i < sizeof TOOLS / sizeof TOOLS[0]; i++) {
            jb_obj_open(out_resp);
            jb_kv_str(out_resp, "name", TOOLS[i].name);
            jb_kv_str(out_resp, "description", TOOLS[i].desc);
            jb_key(out_resp, "inputSchema");
            jb_raw(out_resp, TOOLS[i].schema);
            jb_obj_close(out_resp);
        }
        jb_arr_close(out_resp);
        jb_obj_close(out_resp);
        jb_obj_close(out_resp);
    } else if (!strcmp(method, "tools/call")) {
        handle_tool_call(sc, id, params, out_resp);
    } else if (!strcmp(method, "resources/list")) {
        handle_resources_list(id, out_resp);
    } else if (!strcmp(method, "resources/templates/list")) {
        handle_resource_templates_list(id, out_resp);
    } else if (!strcmp(method, "resources/read")) {
        handle_resources_read(sc, id, params, out_resp);
    } else if (!strcmp(method, "prompts/list")) {
        handle_prompts_list(id, out_resp);
    } else if (!strcmp(method, "prompts/get")) {
        handle_prompts_get(id, params, out_resp);
    } else {
        rpc_err(out_resp, id, -32601, "Method not found");
    }

    json_free(req);
    return true;
}

/* ---------------- stdio transport (NDJSON + Content-Length auto-detect) ---------------- */
static char *read_line_dyn(FILE *f, size_t *out_len) {
    size_t cap = 1024, len = 0;
    char *buf = (char *)malloc(cap);
    int ch;
    if (!buf) return NULL;
    while ((ch = fgetc(f)) != EOF) {
        if (len + 2 >= cap) {
            size_t nc = cap * 2;
            char *nb = (char *)realloc(buf, nc);
            if (!nb) { free(buf); return NULL; }
            buf = nb; cap = nc;
        }
        buf[len++] = (char)ch;
        if (ch == '\n') break;
    }
    if (len == 0 && ch == EOF) { free(buf); return NULL; }
    buf[len] = '\0';
    if (out_len) *out_len = len;
    return buf;
}

int mcp_serve_stdio(ScalpelState *sc) {
    bool use_cl_framing = false;
    if (!sc) return 1;
    LOGI("Scalpel MCP stdio server ready (v%s, %zu tools)",
         MCP_SERVER_VERSION, sizeof TOOLS / sizeof TOOLS[0]);
    for (;;) {
        size_t llen = 0;
        char *line = read_line_dyn(stdin, &llen);
        char *body = NULL;
        size_t blen = 0;
        if (!line) break;

        /* Trim trailing CR/LF */
        while (llen > 0 && (line[llen - 1] == '\n' || line[llen - 1] == '\r')) line[--llen] = '\0';
        if (llen == 0) { free(line); continue; }

        if (!strncmp(line, "Content-Length:", 15) || !strncmp(line, "content-length:", 15)) {
            size_t cl = (size_t)strtoull(line + 15, NULL, 10);
            use_cl_framing = true;
            free(line);
            /* consume header lines until blank line */
            for (;;) {
                size_t hl = 0;
                char *h = read_line_dyn(stdin, &hl);
                if (!h) return 0;
                while (hl > 0 && (h[hl - 1] == '\n' || h[hl - 1] == '\r')) h[--hl] = '\0';
                free(h);
                if (hl == 0) break;
            }
            if (cl == 0 || cl > 32u * 1024u * 1024u) continue;
            body = (char *)malloc(cl + 1);
            if (!body) return 1;
            if (fread(body, 1, cl, stdin) != cl) { free(body); break; }
            body[cl] = '\0';
            blen = cl;
        } else {
            body = line;
            blen = llen;
        }

        {
            JsonBuf resp;
            jb_init(&resp);
            if (mcp_handle_json(sc, body, blen, &resp) && !resp.oom && resp.len > 0) {
                if (use_cl_framing) {
                    fprintf(stdout, "Content-Length: %zu\r\n\r\n", resp.len);
                    fwrite(jb_str_data(&resp), 1, resp.len, stdout);
                } else {
                    fwrite(jb_str_data(&resp), 1, resp.len, stdout);
                    fputc('\n', stdout);
                }
                fflush(stdout);
            }
            jb_free(&resp);
        }
        free(body);
    }
    return 0;
}
