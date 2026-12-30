/* scalpel_state.c - workspace state operations. No SDL here: this file
   also backs the headless --dump mode in main.c. */
#define _POSIX_C_SOURCE 200809L /* mkdir() under -std=c99 */
#if defined(_WIN32)
#include <direct.h> /* _mkdir */
#include <io.h>
#else
#include <unistd.h>
#endif
#include <fcntl.h>
#include <errno.h>
#include <sys/stat.h> /* mkdir/stat/S_ISREG (MinGW+MSVC also provide it) */
#include "scalpel_state.h"
#include "app_core.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <ctype.h>
#include <limits.h>

static void free_analysis(ScalpelState *sc) {
    analysis_free_strings(sc->strings); sc->strings = NULL; sc->nstrings = 0;
    free(sc->funcs); sc->funcs = NULL; sc->nfuncs = 0;
    free(sc->xrefs); sc->xrefs = NULL; sc->nxrefs = 0;
    free(sc->dxrefs); sc->dxrefs = NULL; sc->ndxrefs = 0;
    free(sc->xref_edges); sc->xref_edges = NULL; sc->nxref_edges = 0;
    free(sc->idx); sc->idx = NULL; sc->nidx = 0;
    free(sc->cfg); sc->cfg = NULL; sc->ncfg = 0; sc->cfg_addr = 0; sc->cfg_size = 0;
    sc->intel_func_va = 0;
    analysis_free_entropy(&sc->entropy);
}
static void clear_patches(ScalpelState *sc) {
    free(sc->patches); sc->patches = NULL;
    sc->ntracked = sc->npatch = sc->nunsaved = sc->patch_cap = 0;
    sc->dirty = false;
}
static void clear_marks(ScalpelState *sc) {
    free(sc->marks); sc->marks = NULL; sc->nmarks = sc->mark_cap = 0;
}

void scalpel_consolef(ScalpelState *sc, const char *fmt, ...) {
    char line[128];
    va_list ap;
    if (!sc) return;
    va_start(ap, fmt);
    vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
    if (sc->nconsole >= sc->console_cap) {
        int nc = sc->console_cap ? sc->console_cap * 2 : 64;
        char (*nl)[128] = (char (*)[128])realloc(sc->console, (size_t)nc * sizeof(*nl));
        if (!nl) return;
        sc->console = nl; sc->console_cap = nc;
    }
    snprintf(sc->console[sc->nconsole], 128, "%s", line);
    sc->nconsole++;
    if (sc->nconsole > 512) { /* drop oldest 128 lines */
        memmove(sc->console, sc->console + 128, (size_t)(sc->nconsole - 128) * sizeof(*sc->console));
        sc->nconsole -= 128;
        /* keep a scrolled-up view on the same lines */
        sc->console_scroll = sc->console_scroll > 128 ? sc->console_scroll - 128 : 0;
    }
}
void scalpel_set_status(ScalpelState *sc, const char *fmt, ...) {
    va_list ap;
    if (!sc) return;
    va_start(ap, fmt);
    vsnprintf(sc->status, sizeof sc->status, fmt, ap);
    va_end(ap);
    sc->status_until = time_seconds() + 4.0;
}

/* ---- bookmark sidecar: "<path>.scalpel.marks", one "offset<TAB>note"
   line per mark (decimal offset). Written on every toggle, loaded by
   after_open. The demo binary (no path) keeps marks in memory only.
   Save failures warn in the console instead of failing silently. ---- */
static bool marks_path(const ScalpelState *sc, char *buf, size_t cap) {
    const char *p = sc ? sc->bin.path : ""; /* the editable Open field may name a different file */
    size_t n = strlen(p);
    if (!p[0] || n + 15 > cap) return false; /* ".scalpel.marks" + NUL */
    memcpy(buf, p, n);
    memcpy(buf + n, ".scalpel.marks", 15);
    return true;
}
static bool mark_add(ScalpelState *sc, size_t off, const char *note) {
    int i;
    for (i = 0; i < sc->nmarks; i++) if (sc->marks[i].off == off) return false;
    if (sc->nmarks >= sc->mark_cap) {
        int nc = sc->mark_cap ? sc->mark_cap * 2 : 16;
        BookmarkRec *nm = (BookmarkRec *)realloc(sc->marks, (size_t)nc * sizeof(BookmarkRec));
        if (!nm) return false;
        sc->marks = nm; sc->mark_cap = nc;
    }
    memset(&sc->marks[sc->nmarks], 0, sizeof sc->marks[sc->nmarks]);
    sc->marks[sc->nmarks].off = off;
    snprintf(sc->marks[sc->nmarks].note, sizeof sc->marks[sc->nmarks].note, "%s",
             note && note[0] ? note : "bookmark");
    sc->nmarks++;
    return true;
}
static void marks_save(ScalpelState *sc) {
    char mp[544];
    FILE *f;
    int i;
    if (!marks_path(sc, mp, sizeof mp)) return; /* demo / overlong path: memory only */
    f = fopen(mp, "w");
    if (!f) { scalpel_consolef(sc, "bookmarks: cannot write %s", mp); return; }
    for (i = 0; i < sc->nmarks; i++) {
        char clean[64];
        size_t j;
        snprintf(clean, sizeof clean, "%s", sc->marks[i].note);
        for (j = 0; clean[j]; j++)
            if (clean[j] == '\t' || clean[j] == '\n' || clean[j] == '\r') clean[j] = ' ';
        fprintf(f, "%llu\t%s\n", (unsigned long long)sc->marks[i].off, clean);
    }
    if (fclose(f) != 0) scalpel_consolef(sc, "bookmarks: write failed: %s", mp);
}
static void marks_load(ScalpelState *sc) {
    char mp[544];
    FILE *f;
    char line[256];
    if (!marks_path(sc, mp, sizeof mp)) return;
    f = fopen(mp, "r");
    if (!f) return; /* first open of this file: no sidecar yet */
    while (fgets(line, sizeof line, f)) {
        char *end = NULL, *note;
        unsigned long long off = strtoull(line, &end, 10);
        if (!end || end == line) continue; /* malformed: skip */
        if (off >= (unsigned long long)sc->bin.len) continue; /* stale/out of range */
        note = end;
        while (*note == '\t' || *note == ' ') note++;
        {
            size_t L = strlen(note);
            while (L && (note[L - 1] == '\n' || note[L - 1] == '\r')) note[--L] = '\0';
        }
        mark_add(sc, (size_t)off, note);
    }
    fclose(f);
    if (sc->nmarks > 0)
        scalpel_consolef(sc, "loaded %d bookmark(s) from %s", sc->nmarks, mp);
}

/* ---- patch undo stack: one frame per patch op, LIFO, capped at 256
   frames (oldest dropped). Frames copy the pre-op bytes; if the copy
   cannot be made the op still applies, just without undo. ---- */
static void undo_push(ScalpelState *sc, size_t off, const uint8_t *old, size_t len) {
    uint8_t *copy;
    if (!sc || !old || len == 0) return;
    if (sc->nundo >= sc->undo_cap) {
        int nc = sc->undo_cap ? sc->undo_cap * 2 : 32;
        UndoFrame *nu = (UndoFrame *)realloc(sc->undo, (size_t)nc * sizeof(UndoFrame));
        if (!nu) return;
        sc->undo = nu; sc->undo_cap = nc;
    }
    if (sc->nundo >= 256) { /* drop oldest frame */
        free(sc->undo[0].old);
        memmove(&sc->undo[0], &sc->undo[1], (size_t)(sc->nundo - 1) * sizeof(UndoFrame));
        sc->nundo--;
    }
    copy = (uint8_t *)malloc(len);
    if (!copy) return;
    memcpy(copy, old, len);
    sc->undo[sc->nundo].off = off;
    sc->undo[sc->nundo].len = len;
    sc->undo[sc->nundo].old = copy;
    sc->nundo++;
}
static void clear_undo(ScalpelState *sc) {
    int i;
    if (!sc) return;
    for (i = 0; i < sc->nundo; i++) free(sc->undo[i].old);
    free(sc->undo); sc->undo = NULL; sc->nundo = sc->undo_cap = 0;
}

static int cmp_size_t(const void *pa, const void *pb) {
    size_t a = *(const size_t *)pa, c = *(const size_t *)pb;
    return (a > c) - (a < c);
}
void scalpel_run_deobf(ScalpelState *sc) {
    int i;
    if (!sc || !sc->loaded || !sc->bin.data) return;
    deobf_free(&sc->deobf);
    free(sc->junk_offs); sc->junk_offs = NULL; sc->njunk = 0;
    sc->deobf_ran = false;
    if (!deobf_analyze(&sc->bin, &sc->deobf)) {
        scalpel_consolef(sc, "deobfuscation failed (out of memory?)");
        return;
    }
    sc->deobf_ran = true;
    if (sc->deobf.nannots > 0) {
        size_t *offs = (size_t *)malloc((size_t)sc->deobf.nannots * sizeof(size_t));
        if (offs) {
            int n = 0;
            for (i = 0; i < sc->deobf.nannots; i++)
                if (sc->deobf.annots[i].kind == ANN_JUNK) offs[n++] = sc->deobf.annots[i].off;
            qsort(offs, (size_t)n, sizeof(size_t), cmp_size_t);
            sc->junk_offs = offs;
            sc->njunk = n;
        }
    }
    {
        int resolved = 0;
        for (i = 0; i < sc->deobf.nhashes; i++)
            if (sc->deobf.hashes[i].resolved[0]) resolved++;
        scalpel_consolef(sc, "deobf: %d decoded strings, %d flattened, %d/%d api hashes resolved, %d annotations",
                         sc->deobf.nstrs, sc->deobf.nflats, resolved, sc->deobf.nhashes, sc->deobf.nannots);
    }
}
bool scalpel_is_junk(const ScalpelState *sc, size_t off) {
    int lo = 0, hi;
    if (!sc || !sc->junk_offs) return false;
    hi = sc->njunk - 1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (sc->junk_offs[mid] == off) return true;
        if (sc->junk_offs[mid] < off) lo = mid + 1;
        else hi = mid - 1;
    }
    return false;
}

void scalpel_free(ScalpelState *sc) {
    if (!sc) return;
    deobf_free(&sc->deobf);
    free(sc->junk_offs); sc->junk_offs = NULL; sc->njunk = 0;
    binary_free(&sc->bin);
    free_analysis(sc); /* also drops the CFG cache */
    clear_patches(sc);
    clear_marks(sc);
    clear_undo(sc);
    collab_free(&sc->collab);
    free(sc->intel_pseudo); sc->intel_pseudo = NULL; sc->intel_pseudo_cap = 0;
    free(sc->console); sc->console = NULL; sc->nconsole = sc->console_cap = 0;
}

void scalpel_reanalyze(ScalpelState *sc) {
    if (!sc || !sc->loaded || !sc->bin.data) return;
    free_analysis(sc);
    analysis_strings(&sc->bin, &sc->strings, &sc->nstrings);
    sc->nfuncs = analysis_functions(&sc->bin, &sc->funcs);
    if (sc->nfuncs < 0) { sc->nfuncs = 0; free(sc->funcs); sc->funcs = NULL; }
    sc->xrefs = analysis_xrefs(&sc->bin, &sc->nxrefs);
    sc->dxrefs = analysis_data_xrefs(&sc->bin, &sc->ndxrefs);
    sc->xref_edges = analysis_xref_edges(&sc->bin, &sc->nxref_edges);
    sc->idx = analysis_insn_index(&sc->bin, &sc->nidx);
    analysis_entropy(&sc->bin, &sc->entropy);
    scalpel_sync_func_names(sc);
    scalpel_consolef(sc, "analyzed: %d sections, %d symbols, %d strings, %d functions, %d xrefs, %d insns, entropy %.2f",
                     sc->bin.nsec, sc->bin.nsym, sc->nstrings, sc->nfuncs, sc->nxref_edges, sc->nidx, sc->entropy.avg);
    if (sc->bin.len <= 32u * 1024u * 1024u) {
        scalpel_run_deobf(sc);
    } else {
        deobf_free(&sc->deobf);
        free(sc->junk_offs); sc->junk_offs = NULL; sc->njunk = 0;
        sc->deobf_ran = false;
        scalpel_consolef(sc, "deobfuscation skipped for >32MB image (Deobf page Run forces it)");
    }
}

static void after_open(ScalpelState *sc) {
    const char *bname = sc->is_demo ? "demo" : (sc->bin.path[0] ? sc->bin.path : "binary");
    /* CFG cache is dropped by free_analysis inside scalpel_reanalyze below */
    sc->graph_pan_x = sc->graph_pan_y = 0;
    sc->graph_zoom = -1.0f; /* fit request: refit even if the addr matches the last file */
    sc->loaded = true;
    clear_patches(sc);
    clear_marks(sc);
    clear_undo(sc); /* undo frames reference the previous file's bytes */
    collab_reset_for_binary(&sc->collab, sc->bin.data, sc->bin.len, bname);
    if (sc->collab.session_path[0]) collab_session_load(&sc->collab);
    marks_load(sc); /* per-file sidecar from any previous session */
    sc->cursor = 0; sc->sel_anchor = sc->sel_start = sc->sel_end = 0;
    sc->dis_top_off = 0; sc->hex_top_row = 0;
    sc->side_scroll = 0; sc->side_sel = 0;
    sc->func_filter[0] = '\0'; /* stale filters would blank the Functions tab */
    sc->deobf_sel_kind = -1; sc->deobf_sel_idx = -1; sc->deobf_scroll = 0;
    sc->hist_n = 0; sc->hist_pos = -1;
    sc->nibble_high = true;
    sc->last_draw_cursor = SIZE_MAX;
    scalpel_reanalyze(sc);
    /* seed Chronicle genesis commit if empty */
    if (sc->collab.chron.ncommits == 0) {
        ChronSnapshot snap;
        if (scalpel_chronicle_capture(sc, &snap)) {
            chron_commit(&sc->collab.chron, &snap, "scalpel", "system",
                         "genesis: initial binary analysis", sc->bin.entry, NULL);
            chron_snapshot_free(&snap);
        }
    }
    {
        uint64_t va = sc->bin.entry;
        size_t off = 0;
        if (va && binary_va_to_off(&sc->bin, va, &off)) {
            sc->cursor = off;
            sc->sel_anchor = sc->sel_start = sc->sel_end = off;
            sc->dis_top_off = off;
            scalpel_consolef(sc, "entry 0x%llx -> offset 0x%zx", (unsigned long long)va, off);
        }
    }
    sc->hist[0] = sc->cursor; sc->hist_n = 1; sc->hist_pos = 0;
    scalpel_swarm_start(sc); /* arm autonomous 5-agent RE swarm immediately */
    scalpel_set_status(sc, "%s %s - %zu bytes", binary_format_name(sc->bin.format),
                       binary_arch_name(sc->bin.arch), sc->bin.len);
}

/* ---- recents persistence: one path per line, most-recent-first.
   Location: $SCALPEL_RECENTS_FILE, else $XDG_CONFIG_HOME/scalpel/recents,
   else ~/.config/scalpel/recents (Windows: %APPDATA%\scalpel\recents).
   Best-effort: any failure keeps the in-memory list. ---- */
static void mkdir_one(const char *p) {
#if defined(_WIN32)
    _mkdir(p);
#else
    mkdir(p, 0755);
#endif
}
static void make_parent_dirs(const char *path) {
    char tmp[1024];
    size_t i, n = strlen(path);
    if (!path[0] || n + 1 > sizeof tmp) return;
    memcpy(tmp, path, n + 1);
    for (i = 1; i < n; i++) {
#if defined(_WIN32)
        if (tmp[i] == '/' || tmp[i] == '\\') {
            char sep = tmp[i];
            tmp[i] = '\0'; mkdir_one(tmp); tmp[i] = sep;
        }
#else
        if (tmp[i] == '/') { tmp[i] = '\0'; mkdir_one(tmp); tmp[i] = '/'; }
#endif
    }
}
static bool recents_path(char *buf, size_t cap) {
    const char *v = getenv("SCALPEL_RECENTS_FILE");
    int nw;
    if (v && v[0]) {
        nw = snprintf(buf, cap, "%s", v);
        return nw > 0 && (size_t)nw < cap;
    }
#if defined(_WIN32)
    v = getenv("APPDATA");
    if (v && v[0]) {
        nw = snprintf(buf, cap, "%s\\scalpel\\recents", v);
        return nw > 0 && (size_t)nw < cap;
    }
    return false;
#else
    v = getenv("XDG_CONFIG_HOME");
    if (v && v[0]) {
        nw = snprintf(buf, cap, "%s/scalpel/recents", v);
        return nw > 0 && (size_t)nw < cap;
    }
    v = getenv("HOME");
    if (v && v[0]) {
        nw = snprintf(buf, cap, "%s/.config/scalpel/recents", v);
        return nw > 0 && (size_t)nw < cap;
    }
    return false;
#endif
}
static void recents_save(ScalpelState *sc) {
    char rp[1024];
    FILE *f;
    int i;
    if (!recents_path(rp, sizeof rp)) return; /* nowhere to store: in-memory only */
    make_parent_dirs(rp);
    f = fopen(rp, "w");
    if (!f) { scalpel_consolef(sc, "recents: cannot write %s", rp); return; }
    for (i = 0; i < sc->nrecents; i++) fprintf(f, "%s\n", sc->recents[i]);
    if (fclose(f) != 0) scalpel_consolef(sc, "recents: write failed: %s", rp);
}
static void recents_load(ScalpelState *sc) {
    char rp[1024];
    FILE *f;
    char line[1024];
    if (!recents_path(rp, sizeof rp)) return;
    f = fopen(rp, "r");
    if (!f) return;
    while (fgets(line, sizeof line, f) && sc->nrecents < 8) {
        size_t L = strlen(line);
        int i, dup = 0;
        /* Skip the entire oversized record, including a suffix that
           happens to be a valid file name on its own. */
        if (L == sizeof line - 1 && line[L - 1] != '\n') {
            int c;
            do { c = fgetc(f); } while (c != EOF && c != '\n');
            continue;
        }
        while (L && (line[L - 1] == '\n' || line[L - 1] == '\r')) line[--L] = '\0';
        if (!L || L >= sizeof sc->recents[0]) continue;
        for (i = 0; i < sc->nrecents; i++) if (!strcmp(sc->recents[i], line)) dup = 1;
        if (dup) continue;
        memcpy(sc->recents[sc->nrecents], line, L + 1);
        sc->nrecents++;
    }
    fclose(f);
    /* prune stale entries (moved/deleted files, directories): the home
       list should only offer paths that still open */
    {
        int kept = 0, pruned = 0, i;
        for (i = 0; i < sc->nrecents; i++) {
            struct stat st;
            if (stat(sc->recents[i], &st) == 0 && S_ISREG(st.st_mode)) {
                if (kept != i)
                    snprintf(sc->recents[kept], sizeof sc->recents[0], "%s", sc->recents[i]);
                kept++;
            } else {
                pruned++;
            }
        }
        sc->nrecents = kept;
        if (pruned > 0) {
            recents_save(sc); /* persist the cleaned list */
            scalpel_consolef(sc, "pruned %d missing recent(s)", pruned);
        }
    }
}

static void remember_path(ScalpelState *sc, const char *path) {
    int i, n;
    if (!path || !path[0] || strpbrk(path, "\r\n")) return;
    for (i = 0; i < sc->nrecents; i++) {
        if (!strcmp(sc->recents[i], path)) {
            /* move to front */
            memmove(sc->recents[1], sc->recents[0], (size_t)i * sizeof sc->recents[0]);
            snprintf(sc->recents[0], sizeof sc->recents[0], "%s", path);
            recents_save(sc);
            return;
        }
    }
    n = sc->nrecents < 8 ? sc->nrecents : 7;
    memmove(sc->recents[1], sc->recents[0], (size_t)n * sizeof sc->recents[0]);
    snprintf(sc->recents[0], sizeof sc->recents[0], "%s", path);
    if (sc->nrecents < 8) sc->nrecents++;
    recents_save(sc);
}

bool scalpel_open_path(ScalpelState *sc, const char *path) {
    BinaryFile nb;
    if (!sc || !path || !path[0]) return false;
    /* The stored path is the future save target. Never open a path that
       would be truncated when copied into the workspace. */
    if (strlen(path) >= sizeof nb.path) {
        scalpel_set_status(sc, "open failed: path too long");
        scalpel_consolef(sc, "%s", sc->status);
        return false;
    }
    if (!binary_load(&nb, path)) {
        const char *error = nb.load_error[0] ? nb.load_error : "out of memory";
        scalpel_consolef(sc, "open failed: %s (%s)", path, error);
        scalpel_set_status(sc, "open failed: %s", error);
        binary_free(&nb);
        return false;
    }
    /* path can point into the old image, the toolbar or a recent entry.
       Use the parsed image's stable copy during and after MRU promotion. */
    binary_free(&sc->bin);
    sc->bin = nb;
    sc->is_demo = false;
    remember_path(sc, sc->bin.path);
    snprintf(sc->path_buf, sizeof sc->path_buf, "%s", sc->bin.path);
    scalpel_consolef(sc, "opened %s - %s, %s, %zu bytes", sc->bin.path,
                     binary_format_name(sc->bin.format), binary_arch_name(sc->bin.arch), sc->bin.len);
    if (sc->bin.load_error[0]) scalpel_consolef(sc, "note: %s", sc->bin.load_error);
    after_open(sc);
    return true;
}

bool scalpel_load_demo(ScalpelState *sc) {
    BinaryFile nb = {0};
    uint8_t *buf = NULL;
    size_t len = 0;
    if (!sc) return false;
    if (!binary_make_demo(&buf, &len) || !binary_parse(&nb, buf, len)) {
        free(buf);
        binary_free(&nb);
        scalpel_set_status(sc, "could not load demo binary");
        scalpel_consolef(sc, "%s", sc->status);
        return false;
    }
    free(buf);
    binary_free(&sc->bin);
    sc->bin = nb;
    sc->is_demo = true;
    sc->path_buf[0] = '\0';
    scalpel_consolef(sc, "demo binary loaded (synthetic ELF64 x86-64) - Ctrl+O opens a real file");
    after_open(sc);
    return true;
}

void scalpel_init(ScalpelState *sc, const char *initial_path) {
    if (!sc) return;
    memset(sc, 0, sizeof *sc);
    sc->side_w = 240;
    sc->split_pct = 54;
    sc->focus = FOCUS_HEX;
    sc->follow_lock = true;
    sc->show_entropy = true;
    sc->show_console = false;
    sc->show_swarm_rail = false;
    sc->console_stick = true;
    sc->hist_pos = -1;
    sc->graph_zoom = -1.0f; /* fit on first graph draw */
    sc->dim_junk = true;
    sc->deobf_sel_kind = -1;
    sc->deobf_sel_idx = -1;
    sc->mcp_port = 7777;
    sc->chron_sel_commit = -1;
    recents_load(sc); /* persisted MRU from previous sessions, if any */
    if (!initial_path || !initial_path[0]) initial_path = getenv("SCALPEL_OPEN");
    if (!initial_path || !initial_path[0] || !scalpel_open_path(sc, initial_path))
        scalpel_load_demo(sc);
}

/* The editor highlights changes since open. The unsaved marker compares
   against disk. Keep a record while either comparison needs it, even if
   typing the original byte temporarily removes its highlight. */
static void sync_patches(ScalpelState *sc, bool saved) {
    int i, keep = 0;
    sc->nunsaved = sc->npatch = 0;
    for (i = 0; i < sc->ntracked; i++) {
        PatchRec rec = sc->patches[i];
        uint8_t value = sc->bin.data[rec.off];
        if (saved) rec.saved = value;
        if (value != rec.saved) sc->nunsaved++;
        if (value != rec.orig) sc->npatch++;
        if (value != rec.orig || value != rec.saved) sc->patches[keep++] = rec;
    }
    sc->ntracked = keep;
    sc->dirty = sc->nunsaved != 0;
}

static void after_save(ScalpelState *sc) {
    int count = sc->nunsaved;
    sync_patches(sc, true);
    if (count)
        scalpel_set_status(sc, "saved %d changed byte%s to %s", count, count == 1 ? "" : "s", sc->bin.path);
    else scalpel_set_status(sc, "saved %s", sc->bin.path);
    scalpel_consolef(sc, "%s", sc->status);
}

bool scalpel_save_new(ScalpelState *sc, const char *path) {
    FILE *f;
    int fd;
    bool ok;
    if (!sc || !sc->loaded || !sc->bin.data) return false;
    if (!path || !path[0] || strlen(path) >= sizeof sc->bin.path) {
        scalpel_set_status(sc, "Enter a new file path.");
        return false;
    }
    /* The Open field can name an unrelated file. Create exclusively so
       even a symlink or a file created between checks cannot be replaced. */
#if defined(_WIN32)
    fd = _open(path, _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY, _S_IREAD | _S_IWRITE);
#else
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0666);
#endif
    if (fd < 0) {
        scalpel_set_status(sc, "%s", errno == EEXIST ? "File exists. Choose a new file path."
                                                       : "Could not create the file. Check the path.");
        scalpel_consolef(sc, "save failed: %s", path);
        return false;
    }
#if defined(_WIN32)
    f = _fdopen(fd, "wb");
    if (!f) _close(fd);
#else
    f = fdopen(fd, "wb");
    if (!f) close(fd);
#endif
    ok = f && fwrite(sc->bin.data, 1, sc->bin.len, f) == sc->bin.len && !ferror(f);
    if (f && fclose(f) != 0) ok = false;
    if (!ok) {
        remove(path);
        scalpel_set_status(sc, "Could not write the file. Check available space.");
        scalpel_consolef(sc, "save failed: %s", path);
        return false;
    }
    memmove(sc->bin.path, path, strlen(path) + 1);
    snprintf(sc->path_buf, sizeof sc->path_buf, "%s", sc->bin.path);
    sc->is_demo = false;
    remember_path(sc, sc->bin.path);
    after_save(sc);
    return true;
}

/* Compare against the last saved image in bounded space. Substitute the
   edited bytes in the read buffer only after checking their saved values.
   This catches external changes both inside and outside the edit ranges. */
static bool matches_saved_image(FILE *f, const ScalpelState *sc) {
    uint8_t buf[16384];
    size_t off = 0;
    int i = 0;
    while (off < sc->bin.len) {
        size_t len = sc->bin.len - off;
        if (len > sizeof buf) len = sizeof buf;
        if (fread(buf, 1, len, f) != len) return false;
        while (i < sc->ntracked && sc->patches[i].off < off + len) {
            PatchRec rec = sc->patches[i++];
            if (buf[rec.off - off] != rec.saved) return false;
            buf[rec.off - off] = sc->bin.data[rec.off];
        }
        if (memcmp(buf, sc->bin.data + off, len)) return false;
        off += len;
    }
    return fgetc(f) == EOF && !ferror(f);
}

/* Write consecutive edited bytes together, without truncating the image or
   replacing its inode, permissions, hard links or other metadata. Return
   the processed prefix so a short write can roll back just that prefix. */
static int write_edits(FILE *f, const ScalpelState *sc, int end, bool restore) {
    uint8_t buf[8192];
    int i = 0;
    while (i < end) {
        size_t off = sc->patches[i].off, n = 0, wrote;
        if (sc->bin.data[off] == sc->patches[i].saved) { i++; continue; }
        while (i < end && n < sizeof buf && sc->patches[i].off == off + n) {
            uint8_t value = sc->bin.data[off + n];
            if (value == sc->patches[i].saved) break;
            buf[n++] = restore ? sc->patches[i].saved : value;
            i++;
        }
        if (fseek(f, (long)off, SEEK_SET) != 0) return i - (int)n;
        wrote = fwrite(buf, 1, n, f);
        if (wrote != n || ferror(f)) return i - (int)(n - wrote);
    }
    return i;
}

bool scalpel_save(ScalpelState *sc) {
    FILE *f;
    const char *error = NULL;
    if (!sc || !sc->loaded) { if (sc) scalpel_set_status(sc, "nothing loaded"); return false; }
    if (sc->is_demo) return scalpel_save_new(sc, sc->path_buf);
    f = fopen(sc->bin.path, "r+b");
    if (!f || setvbuf(f, NULL, _IONBF, 0) != 0) {
        error = "Could not open the file for writing.";
    } else if (!matches_saved_image(f, sc)) {
        error = ferror(f) ? "Could not verify the file on disk." : "The file changed on disk.";
    } else if (sc->dirty) {
        int done = write_edits(f, sc, sc->ntracked, false);
        if (done != sc->ntracked || ferror(f) || fflush(f) != 0) {
            clearerr(f);
            if (write_edits(f, sc, done, true) != done || ferror(f) || fflush(f) != 0 ||
                fseek(f, 0, SEEK_SET) != 0 || !matches_saved_image(f, sc))
                error = "Save failed. The file may be partially written.";
            else error = "Save failed. The original bytes are intact.";
        }
    }
    if (f && fclose(f) != 0) error = "Could not close the file. Verify its contents.";
    if (error) {
        scalpel_set_status(sc, "%s", error);
        scalpel_consolef(sc, "%s (%s)", error, sc->bin.path);
        return false;
    }
    after_save(sc);
    return true;
}

/* Sorted offsets let the hex view query both saved and pending changes. */
static int patch_lower_bound(const ScalpelState *sc, size_t off) {
    int lo = 0, hi = sc->ntracked;
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        if (sc->patches[mid].off < off) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

bool scalpel_is_patched(const ScalpelState *sc, size_t off) {
    int i;
    if (!sc || !sc->bin.data || off >= sc->bin.len) return false;
    i = patch_lower_bound(sc, off);
    return i < sc->ntracked && sc->patches[i].off == off &&
           sc->bin.data[off] != sc->patches[i].orig;
}

/* Reserve the whole edit before changing any bytes, including on undo. */
static bool reserve_patches(ScalpelState *sc, int extra) {
    size_t cap, need = (size_t)sc->ntracked + (size_t)extra;
    PatchRec *p;
    if (need <= (size_t)sc->patch_cap) return true;
    cap = sc->patch_cap ? (size_t)sc->patch_cap * 2 : 64;
    if (cap < need || cap > INT_MAX) cap = need;
    if (cap > INT_MAX || cap > SIZE_MAX / sizeof *p) return false;
    p = (PatchRec *)realloc(sc->patches, cap * sizeof *p);
    if (!p) return false;
    sc->patches = p;
    sc->patch_cap = (int)cap;
    return true;
}

/* All edits, including undo, need the same saved-byte bookkeeping.
   A restored value may itself be a patch. Returns -1 on allocation failure. */
static int apply_bytes(ScalpelState *sc, size_t off, const uint8_t *data, size_t len,
                       bool record_undo) {
    uint8_t *old = sc->bin.data + off;
    int first = patch_lower_bound(sc, off), next = first, changed = 0, added = 0;
    size_t i;
    for (i = 0; i < len; i++) {
        bool tracked = next < sc->ntracked && sc->patches[next].off == off + i;
        if (tracked) next++;
        if (old[i] == data[i]) continue;
        changed++;
        if (!tracked) added++;
    }
    if (!changed) return 0;
    if (!reserve_patches(sc, added)) {
        scalpel_set_status(sc, "out of memory: edit cancelled");
        return -1;
    }
    if (record_undo && len <= (1u << 20)) undo_push(sc, off, old, len);
    if (added) {
        /* Open one gap and merge existing records with the new offsets. */
        int dst = first, src = first + added;
        memmove(sc->patches + src, sc->patches + first,
                (size_t)(sc->ntracked - first) * sizeof *sc->patches);
        sc->ntracked += added;
        for (i = 0; i < len && dst < src; i++) {
            if (src < sc->ntracked && sc->patches[src].off == off + i)
                sc->patches[dst++] = sc->patches[src++];
            else if (old[i] != data[i])
                sc->patches[dst++] = (PatchRec){ off + i, old[i], old[i] };
        }
    }
    memmove(old, data, len);
    sync_patches(sc, false);
    /* Instruction lengths may have changed. */
    free(sc->cfg); sc->cfg = NULL; sc->ncfg = 0; sc->cfg_addr = 0; sc->cfg_size = 0;
    free(sc->idx); sc->idx = NULL; sc->nidx = 0;
    sc->idx = analysis_insn_index(&sc->bin, &sc->nidx);
    free(sc->xref_edges); sc->xref_edges = NULL; sc->nxref_edges = 0;
    sc->xref_edges = analysis_xref_edges(&sc->bin, &sc->nxref_edges);
    sc->intel_func_va = 0;
    return changed;
}

int scalpel_patch_bytes(ScalpelState *sc, size_t off, const uint8_t *data, size_t len) {
    int changed;
    if (!sc || !sc->bin.data || !data || off >= sc->bin.len) return 0;
    if (len > sc->bin.len - off) len = sc->bin.len - off;
    if (!len || len > INT_MAX) return 0;
    changed = apply_bytes(sc, off, data, len, true);
    return changed > 0 ? changed : 0;
}

void scalpel_patch_byte(ScalpelState *sc, size_t off, uint8_t v) {
    scalpel_patch_bytes(sc, off, &v, 1);
}

bool scalpel_undo_patch(ScalpelState *sc) {
    UndoFrame *fr;
    if (!sc || !sc->bin.data || sc->nundo <= 0) {
        if (sc) scalpel_set_status(sc, "nothing to undo");
        return false;
    }
    fr = &sc->undo[sc->nundo - 1];
    if (apply_bytes(sc, fr->off, fr->old, fr->len, false) < 0) return false;
    free(fr->old);
    sc->nundo--;
    scalpel_set_status(sc, "patch undone");
    return true;
}

/* Replacing the overlay does not change the file on disk. */
static void restore_open_bytes(ScalpelState *sc) {
    int i;
    for (i = 0; i < sc->ntracked; i++)
        sc->bin.data[sc->patches[i].off] = sc->patches[i].orig;
    sync_patches(sc, false);
    clear_undo(sc);
}

void scalpel_revert_patches(ScalpelState *sc) {
    if (!sc || !sc->bin.data) return;
    restore_open_bytes(sc);
    scalpel_reanalyze(sc);
    scalpel_set_status(sc, "patches reverted");
    scalpel_consolef(sc, "patches reverted");
}

static void hist_push(ScalpelState *sc, size_t off) {
    if (sc->hist_pos >= 0 && sc->hist_pos < sc->hist_n && sc->hist[sc->hist_pos] == off) return;
    if (sc->hist_pos + 1 < sc->hist_n) sc->hist_n = sc->hist_pos + 1; /* truncate fwd */
    if (sc->hist_n >= 128) {
        memmove(sc->hist, sc->hist + 1, 127 * sizeof(size_t));
        sc->hist_n = 127;
        if (sc->hist_pos > 0) sc->hist_pos--;
    }
    sc->hist[sc->hist_n++] = off;
    sc->hist_pos = sc->hist_n - 1;
}

void scalpel_goto_off(ScalpelState *sc, size_t off, bool push_hist) {
    if (!sc || !sc->bin.data || sc->bin.len == 0) return;
    if (off >= sc->bin.len) off = sc->bin.len - 1;
    sc->cursor = off;
    sc->sel_anchor = sc->sel_start = sc->sel_end = off;
    sc->nibble_high = true;
    if (push_hist) hist_push(sc, off);
}
bool scalpel_goto_va(ScalpelState *sc, uint64_t va) {
    size_t off;
    if (!sc || !sc->bin.data) return false;
    if (!binary_va_to_off(&sc->bin, va, &off)) return false;
    scalpel_goto_off(sc, off, true);
    return true;
}
static bool name_contains_ci(const char *name, const char *needle) {
    size_t i, j, nl = strlen(needle);
    if (!name || !needle || !nl) return false;
    for (i = 0; name[i]; i++) {
        for (j = 0; j < nl && name[i + j]; j++)
            if (tolower((unsigned char)name[i + j]) != tolower((unsigned char)needle[j])) break;
        if (j == nl) return true;
    }
    return false;
}
bool scalpel_goto_text(ScalpelState *sc, const char *text) {
    char buf[96];
    size_t n, i;
    char *end = NULL;
    unsigned long long v;
    if (!sc || !text || !sc->bin.data) return false;
    n = strlen(text);
    if (n == 0 || n >= sizeof buf) return false;
    /* trim spaces */
    {
        size_t a = 0, b = n;
        while (a < b && isspace((unsigned char)text[a])) a++;
        while (b > a && isspace((unsigned char)text[b - 1])) b--;
        if (a >= b) return false;
        n = b - a;
        memcpy(buf, text + a, n);
        buf[n] = '\0';
    }
    /* decimal, or 0x-hex with prefix; never octal ("0100" means 100) */
    v = strtoull(buf, &end, (buf[0] == '0' && (buf[1] == 'x' || buf[1] == 'X')) ? 16 : 10);
    if (end && *end == '\0') {
        size_t off = 0;
        if (binary_va_to_off(&sc->bin, (uint64_t)v, &off)) {
            scalpel_goto_off(sc, off, true);
            return true;
        }
        if (v < (unsigned long long)sc->bin.len) {
            scalpel_goto_off(sc, (size_t)v, true);
            return true;
        }
        scalpel_set_status(sc, "address 0x%llx not in image", v);
        return false;
    }
    /* custom renamed symbol? */
    for (i = 0; i < (size_t)sc->collab.nrenames; i++) {
        if (!strcmp(sc->collab.renames[i].name, buf) && sc->collab.renames[i].va) {
            if (scalpel_goto_va(sc, sc->collab.renames[i].va)) return true;
        }
    }
    /* symbol name? */
    for (i = 0; i < (size_t)sc->bin.nsym; i++) {
        if (!strcmp(sc->bin.syms[i].name, buf) && sc->bin.syms[i].addr) {
            if (scalpel_goto_va(sc, sc->bin.syms[i].addr)) return true;
        }
    }
    for (i = 0; i < (size_t)sc->nfuncs; i++) {
        if (!strcmp(sc->funcs[i].name, buf)) {
            scalpel_goto_off(sc, sc->funcs[i].off, true);
            return true;
        }
    }
    /* fuzzy fallback: a unique case-insensitive substring match over
       symbols + functions jumps; ambiguous matches refuse instead of
       guessing. Distinct targets only (symbol/function twins dedup). */
    {
        int distinct = 0, from_func = 0;
        uint64_t first_addr = 0;
        size_t first_off = 0;
        char first_name[96];
        first_name[0] = '\0';
        for (i = 0; i < (size_t)sc->bin.nsym; i++) {
            const BinSymbol *sym = &sc->bin.syms[i];
            if (!sym->addr || !name_contains_ci(sym->name, buf)) continue;
            if (distinct == 0) {
                first_addr = sym->addr;
                snprintf(first_name, sizeof first_name, "%s", sym->name);
                distinct = 1;
            } else if (sym->addr != first_addr) {
                distinct = 2;
                break;
            }
        }
        if (distinct == 1) {
            for (i = 0; i < (size_t)sc->nfuncs; i++) {
                if (sc->funcs[i].addr == first_addr && name_contains_ci(sc->funcs[i].name, buf)) {
                    first_off = sc->funcs[i].off;
                    from_func = 1;
                    break;
                }
            }
        }
        if (distinct < 2) { /* no symbol-side ambiguity: scan functions */
            for (i = 0; i < (size_t)sc->nfuncs; i++) {
                const BinFunction *fn = &sc->funcs[i];
                if (!name_contains_ci(fn->name, buf)) continue;
                if (distinct == 0) {
                    first_addr = fn->addr; first_off = fn->off; from_func = 1;
                    snprintf(first_name, sizeof first_name, "%s", fn->name);
                    distinct = 1;
                } else if (fn->addr != first_addr) {
                    distinct = 2;
                    break;
                }
            }
        }
        if (distinct == 1) {
            if (from_func) scalpel_goto_off(sc, first_off, true);
            else scalpel_goto_va(sc, first_addr);
            scalpel_set_status(sc, "goto: %s", first_name);
            return true;
        }
        if (distinct > 1) {
            scalpel_set_status(sc, "ambiguous: %s (multiple matches, be specific)", buf);
            return false;
        }
    }
    scalpel_set_status(sc, "not found: %s", buf);
    return false;
}
void scalpel_follow(ScalpelState *sc) {
    Insn ins;
    if (!sc || !sc->bin.data) return;
    disasm_at_off(&sc->bin, sc->cursor, &ins);
    if (ins.has_target && ins.is_branch) {
        if (scalpel_goto_va(sc, ins.target)) {
            scalpel_set_status(sc, "followed %s -> 0x%llx", ins.mnemonic, (unsigned long long)ins.target);
            return;
        }
    }
    if (ins.has_ref) { /* data reference (lea/adrp/ldr-lit/indirect): follow it too */
        if (scalpel_goto_va(sc, ins.ref)) {
            scalpel_set_status(sc, "followed ref %s -> 0x%llx", ins.mnemonic, (unsigned long long)ins.ref);
            return;
        }
    }
    scalpel_set_status(sc, "no branch target at cursor (%s)", ins.text);
}
void scalpel_hist_back(ScalpelState *sc) {
    if (!sc || sc->hist_pos <= 0) return;
    sc->hist_pos--;
    scalpel_goto_off(sc, sc->hist[sc->hist_pos], false);
}
void scalpel_hist_fwd(ScalpelState *sc) {
    if (!sc || sc->hist_pos + 1 >= sc->hist_n) return;
    sc->hist_pos++;
    scalpel_goto_off(sc, sc->hist[sc->hist_pos], false);
}
bool scalpel_next_function(ScalpelState *sc, int dir) {
    int i, found = -1;
    if (!sc || !sc->bin.data) return false;
    if (dir == 0) dir = 1;
    for (i = 0; i < sc->nfuncs; i++) {
        if (dir > 0 && sc->funcs[i].off > sc->cursor) { found = i; break; }
        if (dir < 0 && sc->funcs[i].off < sc->cursor) found = i;
    }
    if (found < 0) {
        scalpel_set_status(sc, dir > 0 ? "no next function" : "no previous function");
        return false;
    }
    scalpel_goto_off(sc, sc->funcs[found].off, true);
    sc->dis_top_off = sc->funcs[found].off;
    return true;
}
void scalpel_toggle_bookmark(ScalpelState *sc) {
    int i;
    uint64_t va = 0;
    char note[64];
    if (!sc || !sc->bin.data) return;
    for (i = 0; i < sc->nmarks; i++) {
        if (sc->marks[i].off == sc->cursor) {
            memmove(&sc->marks[i], &sc->marks[i + 1],
                    (size_t)(sc->nmarks - i - 1) * sizeof(BookmarkRec));
            sc->nmarks--;
            marks_save(sc);
            scalpel_set_status(sc, "bookmark removed");
            return;
        }
    }
    binary_off_to_va(&sc->bin, sc->cursor, &va);
    {
        const BinSymbol *sym = va ? binary_symbol_at(&sc->bin, va) : NULL;
        const BinSection *sec = binary_section_at_off(&sc->bin, sc->cursor);
        if (sym && sym->name[0])
            snprintf(note, sizeof note, "%s", sym->name);
        else if (sec && sec->name[0])
            snprintf(note, sizeof note, "%s +0x%zx", sec->name,
                     sc->cursor - (size_t)sec->file_off);
        else
            snprintf(note, sizeof note, "bookmark");
    }
    if (!mark_add(sc, sc->cursor, note)) return; /* OOM (dup already excluded) */
    marks_save(sc);
    scalpel_set_status(sc, "bookmark at 0x%zx: %s", sc->cursor, note);
}
const BinFunction *scalpel_function_at(const ScalpelState *sc, uint64_t va) {
    int lo = 0, hi, ans = -1;
    if (!sc || !sc->funcs || sc->nfuncs == 0) return NULL;
    hi = sc->nfuncs - 1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (sc->funcs[mid].addr <= va) { ans = mid; lo = mid + 1; }
        else hi = mid - 1;
    }
    if (ans < 0) return NULL;
    if (va == sc->funcs[ans].addr) return &sc->funcs[ans];
    /* subtraction form: hostile addr+size cannot wrap the test */
    if (sc->funcs[ans].size && va >= sc->funcs[ans].addr &&
        va - sc->funcs[ans].addr < sc->funcs[ans].size) return &sc->funcs[ans];
    return NULL;
}

void scalpel_find_next(ScalpelState *sc, bool reverse) {
    uint8_t pat_buf[64], mask_buf[64];
    const uint8_t *pat = pat_buf;
    size_t plen = 0, found = SIZE_MAX;
    char pat_text[128];
    bool masked = false;
    if (!sc || !sc->bin.data) return;
    pat_text[0] = '\0';
    if (sc->find_mode == 1) {
        int n = analysis_parse_masked_hex(sc->find_buf, pat_buf, mask_buf, (int)sizeof pat_buf);
        if (n <= 0) {
            scalpel_set_status(sc, "invalid hex pattern (use bytes/wildcards like 48 8b ?? e8)");
            return;
        }
        plen = (size_t)n;
        masked = true;
    } else {
        if (!sc->find_buf[0]) { scalpel_set_status(sc, "type search text in the toolbar"); return; }
        pat = (const uint8_t *)sc->find_buf;
        plen = strlen(sc->find_buf);
    }
    snprintf(pat_text, sizeof pat_text, "%s", sc->find_buf);
    if (!reverse) {
        size_t from = sc->cursor + 1;
        if (sc->sel_end > sc->sel_start && sc->sel_end <= sc->bin.len) from = sc->sel_end;
        found = masked ? analysis_find_masked(&sc->bin, pat_buf, mask_buf, plen, from, true)
                       : analysis_find_bytes(&sc->bin, pat, plen, from, true);
    } else {
        found = masked ? analysis_find_masked_before(&sc->bin, pat_buf, mask_buf, plen, sc->cursor)
                       : analysis_find_bytes_before(&sc->bin, pat, plen, sc->cursor);
        if (found == SIZE_MAX)
            found = masked ? analysis_find_masked_before(&sc->bin, pat_buf, mask_buf, plen, sc->bin.len)
                           : analysis_find_bytes_before(&sc->bin, pat, plen, sc->bin.len);
    }
    if (found == SIZE_MAX) {
        scalpel_set_status(sc, "not found: %s", pat_text);
        return;
    }
    scalpel_goto_off(sc, found, true);
    sc->sel_start = found;
    sc->sel_end = found + plen <= sc->bin.len ? found + plen : sc->bin.len;
    sc->sel_anchor = found;
    scalpel_set_status(sc, "%s at 0x%zx (%zu bytes)", sc->find_mode == 1 ? "bytes" : "text", found, plen);
}

/* ---------------- Intelligence & Collaborative Annotations ---------------- */
static bool resolve_collab_name_cb(void *ctx, uint64_t va, char *out, size_t cap) {
    const ScalpelState *sc = (const ScalpelState *)ctx;
    const char *rn = sc ? collab_get_rename(&sc->collab, va) : NULL;
    if (!rn) return false;
    snprintf(out, cap, "%s", rn);
    return true;
}
static bool resolve_collab_comment_cb(void *ctx, uint64_t va, char *out, size_t cap) {
    const ScalpelState *sc = (const ScalpelState *)ctx;
    const char *cm = sc ? collab_get_comment(&sc->collab, va) : NULL;
    if (!cm) return false;
    snprintf(out, cap, "%s", cm);
    return true;
}
static bool resolve_collab_proto_cb(void *ctx, uint64_t va, char *out, size_t cap) {
    const ScalpelState *sc = (const ScalpelState *)ctx;
    const char *pr = sc ? collab_get_proto(&sc->collab, va) : NULL;
    if (!pr) return false;
    snprintf(out, cap, "%s", pr);
    return true;
}

void scalpel_intel_ctx(const ScalpelState *sc, IntelCtx *out) {
    if (!out) return;
    memset(out, 0, sizeof *out);
    if (!sc) return;
    out->bin = &sc->bin;
    out->funcs = sc->funcs;
    out->nfuncs = sc->nfuncs;
    out->strings = sc->strings;
    out->nstrings = sc->nstrings;
    out->edges = sc->xref_edges;
    out->nedges = sc->nxref_edges;
    out->deobf = &sc->deobf;
    out->deobf_ran = sc->deobf_ran;
    out->entropy = &sc->entropy;
    out->user_ctx = (void *)sc;
    out->resolve_name = resolve_collab_name_cb;
    out->resolve_comment = resolve_collab_comment_cb;
    out->resolve_proto = resolve_collab_proto_cb;
}

void scalpel_display_name(const ScalpelState *sc, uint64_t va, char *out, size_t cap) {
    IntelCtx ic;
    scalpel_intel_ctx(sc, &ic);
    intel_resolve_name(&ic, va, out, cap);
}

void scalpel_sync_func_names(ScalpelState *sc) {
    int i;
    if (!sc || !sc->funcs) return;
    for (i = 0; i < sc->nfuncs; i++) {
        const char *rn = collab_get_rename(&sc->collab, sc->funcs[i].addr);
        if (rn && rn[0]) {
            snprintf(sc->funcs[i].name, sizeof sc->funcs[i].name, "%s", rn);
        } else {
            const BinSymbol *sym = binary_symbol_at(&sc->bin, sc->funcs[i].addr);
            if (sym && sym->defined && sym->addr == sc->funcs[i].addr && sym->name[0])
                snprintf(sc->funcs[i].name, sizeof sc->funcs[i].name, "%s", sym->name);
            else
                snprintf(sc->funcs[i].name, sizeof sc->funcs[i].name, "sub_%llx",
                         (unsigned long long)sc->funcs[i].addr);
        }
    }
}

bool scalpel_rename(ScalpelState *sc, uint64_t va, const char *name, const char *author) {
    if (!sc) return false;
    if (!collab_set_rename(&sc->collab, va, name, author)) return false;
    scalpel_sync_func_names(sc);
    sc->intel_func_va = 0;
    if (sc->collab.session_path[0]) collab_session_save(&sc->collab);
    return true;
}

bool scalpel_set_comment(ScalpelState *sc, uint64_t va, const char *text, const char *author) {
    if (!sc) return false;
    if (!collab_set_comment(&sc->collab, va, text, author)) return false;
    sc->intel_func_va = 0;
    if (sc->collab.session_path[0]) collab_session_save(&sc->collab);
    return true;
}

bool scalpel_set_proto(ScalpelState *sc, uint64_t va, const char *sig, const char *author) {
    if (!sc) return false;
    if (!collab_set_proto(&sc->collab, va, sig, author)) return false;
    sc->intel_func_va = 0;
    if (sc->collab.session_path[0]) collab_session_save(&sc->collab);
    return true;
}

bool scalpel_set_session(ScalpelState *sc, const char *session_path) {
    if (!sc) return false;
    collab_set_session_path(&sc->collab, session_path);
    snprintf(sc->session_buf, sizeof sc->session_buf, "%s", session_path ? session_path : "");
    if (session_path && session_path[0]) {
        if (collab_session_load(&sc->collab)) {
            scalpel_sync_func_names(sc);
            scalpel_consolef(sc, "session loaded: %s (%d commits, %d tasks, %d findings)",
                             session_path, sc->collab.chron.ncommits, sc->collab.ntasks, sc->collab.nfindings);
        } else {
            collab_session_save(&sc->collab);
            scalpel_consolef(sc, "session created: %s", session_path);
        }
    }
    return true;
}

/* ---------------- Chronicle spacetime VCS workspace integration ---------------- */
bool scalpel_chronicle_capture(const ScalpelState *sc, ChronSnapshot *out) {
    ChronPatch *cp = NULL;
    ChronMark *cm = NULL;
    int i, ncp = 0;
    bool ok;
    if (!sc || !out) return false;
    if (sc->ntracked > 0 && sc->bin.data) {
        cp = (ChronPatch *)calloc((size_t)sc->ntracked, sizeof(ChronPatch));
        if (!cp) return false;
        for (i = 0; i < sc->ntracked; i++) {
            size_t o = sc->patches[i].off;
            if (o < sc->bin.len && sc->bin.data[o] != sc->patches[i].orig) {
                cp[ncp].off = o;
                cp[ncp].orig = sc->patches[i].orig;
                cp[ncp].val = sc->bin.data[o];
                ncp++;
            }
        }
    }
    if (sc->nmarks > 0) {
        cm = (ChronMark *)calloc((size_t)sc->nmarks, sizeof(ChronMark));
        if (!cm) { free(cp); return false; }
        for (i = 0; i < sc->nmarks; i++) {
            cm[i].off = sc->marks[i].off;
            snprintf(cm[i].note, sizeof cm[i].note, "%s", sc->marks[i].note);
        }
    }
    ok = collab_to_snapshot(&sc->collab, cp, ncp, cm, sc->nmarks, out);
    free(cp);
    free(cm);
    return ok;
}

bool scalpel_chronicle_apply(ScalpelState *sc, const ChronSnapshot *snap) {
    int i;
    if (!sc || !snap || !sc->bin.data) return false;
    /* Allocate before touching the current edits and keep the saved baseline. */
    if (snap->npatches < 0 || !reserve_patches(sc, snap->npatches)) return false;
    restore_open_bytes(sc);
    for (i = 0; i < snap->npatches; i++) {
        size_t o = snap->patches[i].off;
        uint8_t v = snap->patches[i].val;
        if (o < sc->bin.len && sc->bin.data[o] != v)
            apply_bytes(sc, o, &v, 1, false);
    }
    clear_marks(sc);
    for (i = 0; i < snap->nmarks; i++) {
        if (snap->marks[i].off < sc->bin.len)
            mark_add(sc, snap->marks[i].off, snap->marks[i].note);
    }
    collab_apply_snapshot(&sc->collab, snap);
    scalpel_sync_func_names(sc);
    free(sc->cfg); sc->cfg = NULL; sc->ncfg = 0; sc->cfg_addr = 0; sc->cfg_size = 0;
    free(sc->idx); sc->idx = NULL; sc->nidx = 0;
    sc->idx = analysis_insn_index(&sc->bin, &sc->nidx);
    free(sc->xref_edges); sc->xref_edges = NULL; sc->nxref_edges = 0;
    sc->xref_edges = analysis_xref_edges(&sc->bin, &sc->nxref_edges);
    sc->intel_func_va = 0;
    if (sc->collab.session_path[0]) collab_session_save(&sc->collab);
    return true;
}

bool scalpel_chronicle_commit(ScalpelState *sc, const char *author, const char *role,
                              const char *message, char out_id[65]) {
    ChronSnapshot snap;
    uint64_t fva = 0;
    bool ok;
    if (!sc || !sc->loaded) return false;
    binary_off_to_va(&sc->bin, sc->cursor, &fva);
    if (!scalpel_chronicle_capture(sc, &snap)) return false;
    ok = chron_commit(&sc->collab.chron, &snap, author, role, message, fva, out_id);
    chron_snapshot_free(&snap);
    if (ok) {
        sc->collab.rev++;
        if (sc->collab.session_path[0]) collab_session_save(&sc->collab);
        scalpel_consolef(sc, "chronicle commit %.12s [%s] %s",
                         sc->collab.chron.head_commit,
                         sc->collab.chron.head_branch[0] ? sc->collab.chron.head_branch : "detached",
                         message ? message : "");
    }
    return ok;
}

bool scalpel_chronicle_checkout(ScalpelState *sc, const char *ref, char *err, size_t err_cap) {
    ChronSnapshot snap;
    if (!sc || !sc->loaded) {
        if (err && err_cap) snprintf(err, err_cap, "no binary loaded");
        return false;
    }
    chron_snapshot_init(&snap);
    if (!chron_checkout(&sc->collab.chron, ref, &snap, err, err_cap)) return false;
    scalpel_chronicle_apply(sc, &snap);
    chron_snapshot_free(&snap);
    scalpel_consolef(sc, "chronicle checkout %s -> %.12s", ref, sc->collab.chron.head_commit);
    scalpel_set_status(sc, "Chronicle: %s (%.10s)", ref, sc->collab.chron.head_commit);
    return true;
}

bool scalpel_chronicle_merge(ScalpelState *sc, const char *source_ref,
                             const char *author, const char *role,
                             ChronMergeStrategy strat, const char *message,
                             ChronMergeResult *res) {
    ChronSnapshot merged;
    if (!sc || !sc->loaded) return false;
    chron_snapshot_init(&merged);
    if (!chron_merge(&sc->collab.chron, source_ref, author, role, strat, message, &merged, res))
        return false;
    scalpel_chronicle_apply(sc, &merged);
    chron_snapshot_free(&merged);
    scalpel_consolef(sc, "chronicle merge '%s' -> %.12s", source_ref, sc->collab.chron.head_commit);
    scalpel_set_status(sc, "Chronicle merged %s", source_ref);
    return true;
}
