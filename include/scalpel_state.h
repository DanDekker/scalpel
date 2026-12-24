/* scalpel_state.h - Scalpel workspace state + headless operations
   (open/reanalyze/save/goto/search/patch/bookmarks/console).
   Kept free of SDL/App types so the same logic runs in --dump mode. */
#ifndef SCALPEL_STATE_H
#define SCALPEL_STATE_H

#include "scalpel_binary.h"
#include "scalpel_analysis.h"
#include "scalpel_disasm.h"
#include "scalpel_deobf.h"
#include "scalpel_intel.h"
#include "scalpel_collab.h"
#include "scalpel_swarm.h"

typedef enum {
    SIDE_SECTIONS = 0, SIDE_FUNCTIONS, SIDE_STRINGS,
    SIDE_BOOKMARKS, SIDE_XREFS, SIDE_SYMBOLS, SIDE_COUNT
} SideTab;
typedef enum { FOCUS_NONE = 0, FOCUS_HEX, FOCUS_DISASM, FOCUS_SIDE, FOCUS_CONSOLE } PaneFocus;

typedef struct { size_t off; uint8_t orig, saved; } PatchRec;
typedef struct { size_t off; char note[64]; } BookmarkRec;
typedef struct { size_t off; size_t len; uint8_t *old; } UndoFrame; /* one patch op's prior bytes (malloc'd) */

typedef struct ScalpelState {
    BinaryFile   bin;
    bool         loaded;
    bool         is_demo;
    char         path_buf[512];   /* toolbar open-path field */
    char         recents[8][512]; /* most-recent-first opened files */
    int          nrecents;
    char         goto_buf[64];    /* Go-to address field */
    char         find_buf[128];   /* Find field */
    char         func_filter[64]; /* Functions sidebar filter */
    int          find_mode;       /* 0 = text, 1 = hex bytes */
    size_t       cursor;          /* file-offset cursor */
    size_t       sel_anchor, sel_start, sel_end;
    size_t       dis_top_off;     /* file offset of first visible insn */
    int          hex_top_row;     /* first visible hex row (16 B/row) */
    int          side_scroll;     /* first visible sidebar row */
    int          side_sel;        /* selected sidebar row index */
    int          console_scroll;  /* lines scrolled up from bottom */
    bool         console_stick;
    PaneFocus    focus;
    bool         patch_mode;      /* typing hex edits bytes */
    bool         nibble_high;     /* next typed hex digit is the high nibble */
    uint8_t      nibble_val;
    bool         follow_lock;     /* disasm pane follows hex cursor */
    int          side_tab;
    int          side_w;          /* sidebar width px */
    int          split_pct;       /* disasm pane share of right column, % */
    bool         show_entropy;
    bool         show_console;
    PatchRec    *patches; int ntracked, patch_cap; /* sparse original + last saved bytes */
    int          npatch;          /* bytes different from the image at open */
    int          nunsaved;        /* bytes different from the last save or open */
    UndoFrame   *undo; int nundo, undo_cap; /* patch undo stack (LIFO) */
    BookmarkRec *marks;   int nmarks, mark_cap;
    BinString   *strings; int nstrings;
    BinFunction *funcs;   int nfuncs;
    Xref        *xrefs;   int nxrefs;
    Xref        *dxrefs;  int ndxrefs; /* data xrefs (non-branch refs) */
    XrefEdge    *xref_edges; int nxref_edges; /* directed xref edges */
    InsnIdx     *idx;     int nidx;
    EntropyInfo  entropy;
    CollabHub    collab;  /* multi-agent blackboard + Chronicle VCS */
    char       (*console)[128]; int nconsole, console_cap;
    char         status[160];
    double       status_until;    /* time_seconds() deadline */
    size_t       hist[128]; int hist_n, hist_pos; /* navigation history */
    /* transient pointer interaction (owned by scalpel_ui draw) */
    bool         hex_dragging;
    bool         divider_drag;
    bool         scroll_drag;
    int          scroll_drag_pane; /* 1 hex, 2 disasm, 3 side, 4 console */
    float        scroll_drag_grab; /* px offset into thumb */
    size_t       last_click_off;
    double       last_click_t;
    size_t       last_draw_cursor; /* SIZE_MAX until the first workspace draw after opening */
    bool         focus_path, focus_goto, focus_find; /* toolbar focus requests */
    bool         dirty;           /* bytes differ from the last successful save or open */
    /* control-flow graph view */
    CfgBlock    *cfg; int ncfg;
    uint64_t     cfg_addr;        /* function VA the cache was built for (0 = none) */
    uint64_t     cfg_size;
    float        graph_pan_x, graph_pan_y, graph_zoom;
    bool         graph_dragging;
    float        graph_grab_x, graph_grab_y;
    /* deobfuscation results */
    DeobfResults deobf;
    bool         deobf_ran;
    size_t      *junk_offs; int njunk;   /* sorted ANN_JUNK offsets (dimming) */
    bool         dim_junk;
    int          deobf_scroll;
    int          deobf_sel_kind;         /* -1 none, 0 string, 1 flat, 2 hash, 3 annot */
    int          deobf_sel_idx;
    int          dis_visible_rows, hex_visible_rows; /* filled by draw, used by keys */
    int          side_visible_rows;  /* filled by draw, used by keys */
    Rect         rect_hex, rect_dis, rect_side, rect_console; /* last-drawn pane rects */
    /* inline rename/comment quick-edit state */
    bool         show_rename_bar;
    bool         show_comment_bar;
    bool         focus_rename;
    bool         focus_comment;
    char         rename_buf[96];
    char         comment_buf[192];
    char         proto_buf[160];
    /* Intel / Pseudocode UI cache */
    uint64_t     intel_func_va;
    uint64_t     intel_collab_rev;
    char        *intel_pseudo;
    size_t       intel_pseudo_cap;
    int          intel_scroll;
    int          intel_subtab;      /* 0 = Function & Pseudocode, 1 = Triage & Call Graph */
    /* Agents + Chronicle UI state */
    int          agents_subtab;     /* 0 = Swarm & Tasks, 1 = Findings & Feed, 2 = Chronicle VCS */
    int          agents_scroll;
    int          tasks_scroll;
    int          findings_scroll;
    int          chron_scroll;
    int          chron_sel_commit;
    char         agent_msg_buf[256];
    char         task_title_buf[96];
    char         chron_msg_buf[160];
    char         chron_branch_buf[64];
    char         chron_bundle_buf[256];
    char         session_buf[512];
    int          mcp_port;
    bool         mcp_running;
    bool         mcp_want_toggle;
    /* Autonomous 5-agent RE & malware hunting swarm */
    SwarmState   swarm;
    bool         show_swarm_rail;   /* live Discoveries & Swarm dock in Inspect */
    int          swarm_filter;      /* 0=All, 1=High/Crit, 2=Crypto/IOC, 3=Obf */
    int          swarm_scroll;
    /* Right-click context menu (Workspace Disasm/Hex) */
    bool         ctx_open;
    bool         ctx_from_hex;
    float        ctx_x, ctx_y;
    size_t       ctx_off;
    uint64_t     ctx_va;
} ScalpelState;

void scalpel_init(ScalpelState *sc, const char *initial_path);
void scalpel_free(ScalpelState *sc);
void scalpel_consolef(ScalpelState *sc, const char *fmt, ...);
void scalpel_set_status(ScalpelState *sc, const char *fmt, ...);

/* A failed open or demo load preserves the current workspace. */
bool scalpel_open_path(ScalpelState *sc, const char *path);
bool scalpel_load_demo(ScalpelState *sc);
void scalpel_reanalyze(ScalpelState *sc);
bool scalpel_save(ScalpelState *sc);
/* First save of the demo, or a recovery copy. Never replace an existing file. */
bool scalpel_save_new(ScalpelState *sc, const char *path);
void scalpel_revert_patches(ScalpelState *sc);
/* Undo the most recent patch op (one byte, or one bulk patch).
   Returns false when the undo stack is empty. */
bool scalpel_undo_patch(ScalpelState *sc);

void scalpel_goto_off(ScalpelState *sc, size_t off, bool push_hist);
bool scalpel_goto_va(ScalpelState *sc, uint64_t va);
/* Accepts decimal, 0x-hex (VA first, then file offset), or a symbol name. */
bool scalpel_goto_text(ScalpelState *sc, const char *text);
void scalpel_follow(ScalpelState *sc);          /* Enter on current insn */
void scalpel_hist_back(ScalpelState *sc);
void scalpel_hist_fwd(ScalpelState *sc);
/* Jump to the next (dir > 0) or previous (dir < 0) function start.
   Returns false + status message when there is none. */
bool scalpel_next_function(ScalpelState *sc, int dir);
void scalpel_toggle_bookmark(ScalpelState *sc);
bool scalpel_is_patched(const ScalpelState *sc, size_t off);
void scalpel_patch_byte(ScalpelState *sc, size_t off, uint8_t v);
/* Bulk patch (one index rebuild). Returns bytes patched. */
int scalpel_patch_bytes(ScalpelState *sc, size_t off, const uint8_t *data, size_t len);
bool scalpel_is_junk(const ScalpelState *sc, size_t off);
/* Run (or re-run) the deobfuscation pass now; rebuilds the junk index. */
void scalpel_run_deobf(ScalpelState *sc);
void scalpel_find_next(ScalpelState *sc, bool reverse);
const BinFunction *scalpel_function_at(const ScalpelState *sc, uint64_t va);

/* Intelligence + collaborative annotations */
void scalpel_intel_ctx(const ScalpelState *sc, IntelCtx *out);
void scalpel_display_name(const ScalpelState *sc, uint64_t va, char *out, size_t cap);
void scalpel_sync_func_names(ScalpelState *sc);
bool scalpel_rename(ScalpelState *sc, uint64_t va, const char *name, const char *author);
bool scalpel_set_comment(ScalpelState *sc, uint64_t va, const char *text, const char *author);
bool scalpel_set_proto(ScalpelState *sc, uint64_t va, const char *sig, const char *author);
bool scalpel_set_session(ScalpelState *sc, const char *session_path);

/* Chronicle spacetime VCS workspace operations */
bool scalpel_chronicle_capture(const ScalpelState *sc, ChronSnapshot *out);
bool scalpel_chronicle_apply(ScalpelState *sc, const ChronSnapshot *snap);
bool scalpel_chronicle_commit(ScalpelState *sc, const char *author, const char *role,
                              const char *message, char out_id[65]);
bool scalpel_chronicle_checkout(ScalpelState *sc, const char *ref, char *err, size_t err_cap);
bool scalpel_chronicle_merge(ScalpelState *sc, const char *source_ref,
                             const char *author, const char *role,
                             ChronMergeStrategy strat, const char *message,
                             ChronMergeResult *res);

#endif
