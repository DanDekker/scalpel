/* scalpel_collab.h - Multi-agent collaboration blackboard, lease locks,
   task board, annotations, findings with peer review, inter-agent message
   bus, GUI remote-control queue, and embedded Chronicle spacetime VCS.
   First-party C99, headless (no SDL). */
#ifndef SCALPEL_COLLAB_H
#define SCALPEL_COLLAB_H

#include "scalpel_chronicle.h"
#include "scalpel_intel.h"

typedef enum {
    AGENT_ACTIVE = 0,
    AGENT_WORKING,
    AGENT_IDLE,
    AGENT_BLOCKED,
    AGENT_OFFLINE
} AgentStatus;

typedef struct {
    char     id[64];
    char     name[64];
    char     role[32];         /* coordinator, triage, deobf, crypto, vuln, verifier, human */
    char     capabilities[128];
    int      status;           /* AgentStatus */
    uint64_t focus_va;
    int      current_task_id;
    int64_t  last_seen;
    int      actions;
} CollabAgent;

typedef struct {
    int      id;
    char     agent_id[64];
    uint64_t start_va;
    uint64_t end_va;           /* exclusive end VA */
    char     reason[128];
    int64_t  expires_at;       /* Unix epoch seconds */
} CollabLock;

typedef enum {
    TASK_OPEN = 0,
    TASK_CLAIMED,
    TASK_IN_PROGRESS,
    TASK_REVIEW,
    TASK_DONE,
    TASK_BLOCKED
} TaskStatus;

typedef struct {
    int      id;
    char     title[96];
    char     desc[256];
    uint64_t target_va;
    int      priority;         /* 0 low, 1 normal, 2 high, 3 critical */
    int      status;           /* TaskStatus */
    char     assignee[64];
    char     created_by[64];
    int      depends_on;       /* 0 = none */
    char     result[160];
    int64_t  created_at;
    int64_t  updated_at;
} CollabTask;

typedef enum {
    FINDING_HYPOTHESIS = 0,
    FINDING_VERIFIED   = 1,
    FINDING_DISPUTED   = 2,
    FINDING_REJECTED   = 3
} FindingStatus;

typedef struct {
    int      id;
    uint64_t va;
    uint64_t len;
    char     category[24];     /* vuln, malware, crypto, obfuscation, logic, note */
    int      severity;         /* 0 info, 1 low, 2 med, 3 high, 4 crit */
    int      confidence;       /* 0..100 */
    int      status;           /* FindingStatus */
    char     title[96];
    char     detail[256];
    char     author[64];
    char     reviewed_by[64];
    char     review_note[128];
    int64_t  timestamp;
} CollabFinding;

typedef struct {
    uint64_t va;
    char     name[96];
    char     author[64];
    int64_t  timestamp;
} CollabRename;

typedef struct {
    uint64_t va;
    char     text[192];
    char     author[64];
    int64_t  timestamp;
} CollabComment;

typedef struct {
    uint64_t va;
    char     sig[160];
    char     author[64];
    int64_t  timestamp;
} CollabProto;

typedef struct {
    int      seq;
    char     from[64];
    char     to[64];           /* "*" broadcast, agent_id, or "@role" */
    char     topic[32];        /* general, handoff, question, alert, finding, patch, chronicle */
    uint64_t ref_va;
    char     body[320];
    int64_t  timestamp;
} CollabMsg;

typedef enum {
    GUI_CMD_NONE = 0,
    GUI_CMD_GOTO,
    GUI_CMD_PAGE,
    GUI_CMD_TOAST,
    GUI_CMD_SELECT,
    GUI_CMD_TOGGLE_ENTROPY,
    GUI_CMD_TOGGLE_CONSOLE,
    GUI_CMD_TOGGLE_PATCH,
    GUI_CMD_THEME
} GuiCmdKind;

typedef struct {
    int      kind; /* GuiCmdKind */
    uint64_t va;
    uint64_t len;
    int      ival;
    char     text[160];
    char     author[64];
} CollabGuiCmd;

#define COLLAB_MAX_GUI_CMDS 32
typedef struct {
    uint64_t       rev;
    int            next_task_id;
    int            next_finding_id;
    int            next_lock_id;
    int            next_msg_seq;

    CollabAgent   *agents;   int nagents, agent_cap;
    CollabLock    *locks;    int nlocks, lock_cap;
    CollabTask    *tasks;    int ntasks, task_cap;
    CollabFinding *findings; int nfindings, finding_cap;
    CollabRename  *renames;  int nrenames, rename_cap;
    CollabComment *comments; int ncomments, comment_cap;
    CollabProto   *protos;   int nprotos, proto_cap;
    CollabMsg     *msgs;     int nmsgs, msg_cap;

    ChronRepo      chron;

    /* Shared session file for cross-process multi-agent sync */
    char           session_path[512];
    int64_t        session_mtime;

    /* Live GUI telemetry & remote control queue */
    bool           gui_attached;
    int            gui_page;
    uint64_t       gui_cursor_va;
    size_t         gui_cursor_off;
    bool           gui_light_mode;
    CollabGuiCmd   gui_cmds[COLLAB_MAX_GUI_CMDS];
    int            ngui_cmds;
} CollabHub;

void collab_init(CollabHub *h, const uint8_t *bin_data, size_t bin_len, const char *bin_name);
void collab_free(CollabHub *h);
void collab_reset_for_binary(CollabHub *h, const uint8_t *bin_data, size_t bin_len, const char *bin_name);

/* Agents */
CollabAgent *collab_agent_register(CollabHub *h, const char *id, const char *name,
                                   const char *role, const char *caps, uint64_t focus_va);
CollabAgent *collab_agent_find(CollabHub *h, const char *id);
bool         collab_agent_heartbeat(CollabHub *h, const char *id, int status,
                                    uint64_t focus_va, int task_id);

/* Region locks */
void        collab_prune_locks(CollabHub *h);
CollabLock *collab_find_conflict_lock(CollabHub *h, const char *agent_id,
                                      uint64_t start_va, uint64_t end_va);
bool        collab_lock_acquire(CollabHub *h, const char *agent_id,
                                uint64_t start_va, uint64_t end_va,
                                const char *reason, int lease_sec,
                                char *err, size_t err_cap, int *out_lock_id);
bool        collab_lock_release(CollabHub *h, const char *agent_id, int lock_id, uint64_t va);

/* Tasks */
CollabTask *collab_task_create(CollabHub *h, const char *title, const char *desc,
                               uint64_t target_va, int priority, int depends_on,
                               const char *created_by, const char *assign_to);
CollabTask *collab_task_find(CollabHub *h, int id);
bool        collab_task_claim(CollabHub *h, int task_id, const char *agent_id,
                              bool auto_lock, char *err, size_t err_cap);
bool        collab_task_update(CollabHub *h, int task_id, const char *agent_id,
                               int new_status, const char *result, const char *handoff_to,
                               char *err, size_t err_cap);
int         collab_auto_plan(CollabHub *h, const BinaryTriage *tr, const DeobfResults *dr,
                             bool deobf_ran, const char *author);

/* Annotations (renames, comments, prototypes) */
bool        collab_set_rename(CollabHub *h, uint64_t va, const char *name, const char *author);
const char *collab_get_rename(const CollabHub *h, uint64_t va);
bool        collab_set_comment(CollabHub *h, uint64_t va, const char *text, const char *author);
const char *collab_get_comment(const CollabHub *h, uint64_t va);
bool        collab_set_proto(CollabHub *h, uint64_t va, const char *sig, const char *author);
const char *collab_get_proto(const CollabHub *h, uint64_t va);

/* Findings + peer review */
CollabFinding *collab_finding_add(CollabHub *h, uint64_t va, uint64_t len,
                                  const char *category, int severity, int confidence,
                                  const char *title, const char *detail, const char *author);
CollabFinding *collab_finding_find(CollabHub *h, int id);
bool           collab_finding_review(CollabHub *h, int id, const char *reviewer,
                                     int new_status, int new_confidence, const char *note,
                                     char *err, size_t err_cap);

/* Inter-agent message bus */
CollabMsg *collab_msg_send(CollabHub *h, const char *from, const char *to,
                           const char *topic, uint64_t ref_va, const char *body);
int        collab_msg_unread(const CollabHub *h, const char *agent_id, const char *role, int since_seq);

/* GUI remote-control queue */
bool collab_gui_push(CollabHub *h, const CollabGuiCmd *cmd);
bool collab_gui_pop(CollabHub *h, CollabGuiCmd *out);

/* Chronicle integration helpers (convert live working tree <-> ChronSnapshot) */
bool collab_to_snapshot(const CollabHub *h, const ChronPatch *patches, int npatches,
                        const ChronMark *marks, int nmarks, ChronSnapshot *out);
void collab_apply_snapshot(CollabHub *h, const ChronSnapshot *snap);

/* Cross-process session persistence & live sync */
void collab_set_session_path(CollabHub *h, const char *path);
bool collab_session_save(CollabHub *h);
bool collab_session_load(CollabHub *h);
bool collab_session_sync(CollabHub *h); /* reload only if disk mtime changed */

/* Unified Markdown report generator */
size_t collab_export_report_md(const CollabHub *h, const BinaryFile *b,
                               const BinaryTriage *tr, const DeobfResults *dr,
                               bool deobf_ran, char *out, size_t cap);

/* Human-readable enum name helpers */
const char *collab_agent_status_name(int s);
const char *collab_task_status_name(int s);
const char *collab_finding_status_name(int s);
const char *collab_severity_name(int s);

#endif
