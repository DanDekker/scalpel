/* scalpel_collab.c - Multi-agent collaboration blackboard, locks, tasks,
   annotations, findings with peer review, inter-agent messaging, Chronicle
   bridge, and atomic cross-process session sync. First-party C99. */
#define _POSIX_C_SOURCE 200809L
#include "scalpel_collab.h"
#include <sys/stat.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int64_t now_epoch(void) { return (int64_t)time(NULL); }

const char *collab_agent_status_name(int s) {
    switch (s) {
    case AGENT_ACTIVE:  return "active";
    case AGENT_WORKING: return "working";
    case AGENT_IDLE:    return "idle";
    case AGENT_BLOCKED: return "blocked";
    default:            return "offline";
    }
}
const char *collab_task_status_name(int s) {
    switch (s) {
    case TASK_OPEN:        return "open";
    case TASK_CLAIMED:     return "claimed";
    case TASK_IN_PROGRESS: return "in_progress";
    case TASK_REVIEW:      return "review";
    case TASK_DONE:        return "done";
    default:               return "blocked";
    }
}
const char *collab_finding_status_name(int s) {
    switch (s) {
    case FINDING_HYPOTHESIS: return "hypothesis";
    case FINDING_VERIFIED:   return "verified";
    case FINDING_DISPUTED:   return "disputed";
    default:                 return "rejected";
    }
}
const char *collab_severity_name(int s) {
    switch (s) {
    case 4:  return "critical";
    case 3:  return "high";
    case 2:  return "medium";
    case 1:  return "low";
    default: return "info";
    }
}

void collab_init(CollabHub *h, const uint8_t *bin_data, size_t bin_len, const char *bin_name) {
    if (!h) return;
    memset(h, 0, sizeof *h);
    h->next_task_id = 1;
    h->next_finding_id = 1;
    h->next_lock_id = 1;
    h->next_msg_seq = 1;
    chron_repo_init(&h->chron, bin_data, bin_len, bin_name);
}

static void clear_dynamic(CollabHub *h) {
    free(h->agents);   h->agents = NULL;   h->nagents = h->agent_cap = 0;
    free(h->locks);    h->locks = NULL;    h->nlocks = h->lock_cap = 0;
    free(h->tasks);    h->tasks = NULL;    h->ntasks = h->task_cap = 0;
    free(h->findings); h->findings = NULL; h->nfindings = h->finding_cap = 0;
    free(h->renames);  h->renames = NULL;  h->nrenames = h->rename_cap = 0;
    free(h->comments); h->comments = NULL; h->ncomments = h->comment_cap = 0;
    free(h->protos);   h->protos = NULL;   h->nprotos = h->proto_cap = 0;
    free(h->msgs);     h->msgs = NULL;     h->nmsgs = h->msg_cap = 0;
    h->ngui_cmds = 0;
}

void collab_free(CollabHub *h) {
    if (!h) return;
    clear_dynamic(h);
    chron_repo_free(&h->chron);
    memset(h, 0, sizeof *h);
}

void collab_reset_for_binary(CollabHub *h, const uint8_t *bin_data, size_t bin_len, const char *bin_name) {
    char saved_sess[512];
    bool saved_gui;
    if (!h) return;
    snprintf(saved_sess, sizeof saved_sess, "%s", h->session_path);
    saved_gui = h->gui_attached;
    clear_dynamic(h);
    chron_repo_free(&h->chron);
    memset(h, 0, sizeof *h);
    h->next_task_id = 1;
    h->next_finding_id = 1;
    h->next_lock_id = 1;
    h->next_msg_seq = 1;
    h->gui_attached = saved_gui;
    snprintf(h->session_path, sizeof h->session_path, "%s", saved_sess);
    chron_repo_init(&h->chron, bin_data, bin_len, bin_name);
}

/* ---------------- agents ---------------- */
CollabAgent *collab_agent_find(CollabHub *h, const char *id) {
    int i;
    if (!h || !id || !id[0]) return NULL;
    for (i = 0; i < h->nagents; i++)
        if (!strcmp(h->agents[i].id, id)) return &h->agents[i];
    return NULL;
}

CollabAgent *collab_agent_register(CollabHub *h, const char *id, const char *name,
                                   const char *role, const char *caps, uint64_t focus_va) {
    CollabAgent *a;
    if (!h || !id || !id[0]) return NULL;
    a = collab_agent_find(h, id);
    if (!a) {
        if (h->nagents >= h->agent_cap) {
            int nc = h->agent_cap ? h->agent_cap * 2 : 8;
            CollabAgent *na = (CollabAgent *)realloc(h->agents, (size_t)nc * sizeof(CollabAgent));
            if (!na) return NULL;
            h->agents = na; h->agent_cap = nc;
        }
        a = &h->agents[h->nagents++];
        memset(a, 0, sizeof *a);
        snprintf(a->id, sizeof a->id, "%s", id);
    }
    snprintf(a->name, sizeof a->name, "%s", (name && name[0]) ? name : id);
    snprintf(a->role, sizeof a->role, "%s", (role && role[0]) ? role : "reverser");
    if (caps) snprintf(a->capabilities, sizeof a->capabilities, "%s", caps);
    a->status = AGENT_ACTIVE;
    if (focus_va) a->focus_va = focus_va;
    a->last_seen = now_epoch();
    h->rev++;
    return a;
}

bool collab_agent_heartbeat(CollabHub *h, const char *id, int status,
                            uint64_t focus_va, int task_id) {
    CollabAgent *a = collab_agent_find(h, id);
    if (!a) a = collab_agent_register(h, id, id, "reverser", "", focus_va);
    if (!a) return false;
    if (status >= AGENT_ACTIVE && status <= AGENT_OFFLINE) a->status = status;
    if (focus_va) a->focus_va = focus_va;
    if (task_id >= 0) a->current_task_id = task_id;
    a->last_seen = now_epoch();
    a->actions++;
    h->rev++;
    return true;
}

/* ---------------- region locks ---------------- */
void collab_prune_locks(CollabHub *h) {
    int64_t now;
    int i, w = 0;
    if (!h || h->nlocks <= 0) return;
    now = now_epoch();
    for (i = 0; i < h->nlocks; i++) {
        if (h->locks[i].expires_at == 0 || h->locks[i].expires_at > now) {
            if (w != i) h->locks[w] = h->locks[i];
            w++;
        }
    }
    h->nlocks = w;
}

static bool ranges_overlap(uint64_t a0, uint64_t a1, uint64_t b0, uint64_t b1) {
    if (a1 <= a0) a1 = a0 + 1;
    if (b1 <= b0) b1 = b0 + 1;
    return a0 < b1 && b0 < a1;
}

CollabLock *collab_find_conflict_lock(CollabHub *h, const char *agent_id,
                                      uint64_t start_va, uint64_t end_va) {
    int i;
    if (!h) return NULL;
    collab_prune_locks(h);
    for (i = 0; i < h->nlocks; i++) {
        if (agent_id && agent_id[0] && !strcmp(h->locks[i].agent_id, agent_id)) continue;
        if (ranges_overlap(start_va, end_va, h->locks[i].start_va, h->locks[i].end_va))
            return &h->locks[i];
    }
    return NULL;
}

bool collab_lock_acquire(CollabHub *h, const char *agent_id,
                         uint64_t start_va, uint64_t end_va,
                         const char *reason, int lease_sec,
                         char *err, size_t err_cap, int *out_lock_id) {
    CollabLock *conflict;
    int i;
    if (!h || !agent_id || !agent_id[0]) {
        if (err && err_cap) snprintf(err, err_cap, "agent_id required");
        return false;
    }
    if (end_va <= start_va) end_va = start_va + 1;
    if (lease_sec <= 0) lease_sec = 300;
    if (lease_sec > 86400) lease_sec = 86400;

    conflict = collab_find_conflict_lock(h, agent_id, start_va, end_va);
    if (conflict) {
        if (err && err_cap)
            snprintf(err, err_cap, "range 0x%llx..0x%llx locked by '%s' (%s)",
                     (unsigned long long)conflict->start_va, (unsigned long long)conflict->end_va,
                     conflict->agent_id, conflict->reason);
        return false;
    }
    /* Renew existing identical/overlapping lock owned by same agent */
    for (i = 0; i < h->nlocks; i++) {
        if (!strcmp(h->locks[i].agent_id, agent_id) &&
            ranges_overlap(start_va, end_va, h->locks[i].start_va, h->locks[i].end_va)) {
            if (start_va < h->locks[i].start_va) h->locks[i].start_va = start_va;
            if (end_va > h->locks[i].end_va) h->locks[i].end_va = end_va;
            if (reason && reason[0]) snprintf(h->locks[i].reason, sizeof h->locks[0].reason, "%s", reason);
            h->locks[i].expires_at = now_epoch() + lease_sec;
            if (out_lock_id) *out_lock_id = h->locks[i].id;
            h->rev++;
            return true;
        }
    }
    if (h->nlocks >= h->lock_cap) {
        int nc = h->lock_cap ? h->lock_cap * 2 : 16;
        CollabLock *nl = (CollabLock *)realloc(h->locks, (size_t)nc * sizeof(CollabLock));
        if (!nl) { if (err && err_cap) snprintf(err, err_cap, "out of memory"); return false; }
        h->locks = nl; h->lock_cap = nc;
    }
    {
        CollabLock *lk = &h->locks[h->nlocks++];
        memset(lk, 0, sizeof *lk);
        lk->id = h->next_lock_id++;
        snprintf(lk->agent_id, sizeof lk->agent_id, "%s", agent_id);
        lk->start_va = start_va;
        lk->end_va = end_va;
        snprintf(lk->reason, sizeof lk->reason, "%s", (reason && reason[0]) ? reason : "analysis");
        lk->expires_at = now_epoch() + lease_sec;
        if (out_lock_id) *out_lock_id = lk->id;
    }
    h->rev++;
    return true;
}

bool collab_lock_release(CollabHub *h, const char *agent_id, int lock_id, uint64_t va) {
    int i;
    bool released = false;
    if (!h) return false;
    for (i = 0; i < h->nlocks; ) {
        bool match = (lock_id > 0 && h->locks[i].id == lock_id) ||
                     (lock_id <= 0 && va && va >= h->locks[i].start_va && va < h->locks[i].end_va) ||
                     (lock_id <= 0 && va == 0 && agent_id && !strcmp(h->locks[i].agent_id, agent_id));
        if (match && (!agent_id || !agent_id[0] || !strcmp(agent_id, "coordinator") ||
                      !strcmp(agent_id, "human") || !strcmp(h->locks[i].agent_id, agent_id))) {
            memmove(&h->locks[i], &h->locks[i + 1], (size_t)(h->nlocks - i - 1) * sizeof(CollabLock));
            h->nlocks--;
            released = true;
            continue;
        }
        i++;
    }
    if (released) h->rev++;
    return released;
}

/* ---------------- task board ---------------- */
CollabTask *collab_task_find(CollabHub *h, int id) {
    int i;
    if (!h || id <= 0) return NULL;
    for (i = 0; i < h->ntasks; i++) if (h->tasks[i].id == id) return &h->tasks[i];
    return NULL;
}

CollabTask *collab_task_create(CollabHub *h, const char *title, const char *desc,
                               uint64_t target_va, int priority, int depends_on,
                               const char *created_by, const char *assign_to) {
    CollabTask *t;
    if (!h || !title || !title[0]) return NULL;
    if (h->ntasks >= h->task_cap) {
        int nc = h->task_cap ? h->task_cap * 2 : 16;
        CollabTask *nt = (CollabTask *)realloc(h->tasks, (size_t)nc * sizeof(CollabTask));
        if (!nt) return NULL;
        h->tasks = nt; h->task_cap = nc;
    }
    t = &h->tasks[h->ntasks++];
    memset(t, 0, sizeof *t);
    t->id = h->next_task_id++;
    snprintf(t->title, sizeof t->title, "%s", title);
    snprintf(t->desc, sizeof t->desc, "%s", desc ? desc : "");
    t->target_va = target_va;
    t->priority = priority < 0 ? 0 : (priority > 3 ? 3 : priority);
    t->depends_on = depends_on > 0 ? depends_on : 0;
    snprintf(t->created_by, sizeof t->created_by, "%s", (created_by && created_by[0]) ? created_by : "human");
    if (assign_to && assign_to[0]) {
        snprintf(t->assignee, sizeof t->assignee, "%s", assign_to);
        t->status = TASK_CLAIMED;
    } else {
        t->status = TASK_OPEN;
    }
    t->created_at = t->updated_at = now_epoch();
    h->rev++;
    return t;
}

bool collab_task_claim(CollabHub *h, int task_id, const char *agent_id,
                       bool auto_lock, char *err, size_t err_cap) {
    CollabTask *t;
    if (!h || !agent_id || !agent_id[0]) {
        if (err && err_cap) snprintf(err, err_cap, "agent_id required");
        return false;
    }
    t = collab_task_find(h, task_id);
    if (!t) {
        if (err && err_cap) snprintf(err, err_cap, "task #%d not found", task_id);
        return false;
    }
    if (t->depends_on > 0) {
        CollabTask *dep = collab_task_find(h, t->depends_on);
        if (dep && dep->status != TASK_DONE) {
            if (err && err_cap) snprintf(err, err_cap, "task #%d depends on unfinished task #%d", task_id, dep->id);
            return false;
        }
    }
    if (t->status != TASK_OPEN && strcmp(t->assignee, agent_id) != 0) {
        if (err && err_cap) snprintf(err, err_cap, "task #%d already owned by '%s' (%s)",
                                     task_id, t->assignee, collab_task_status_name(t->status));
        return false;
    }
    if (auto_lock && t->target_va) {
        if (!collab_lock_acquire(h, agent_id, t->target_va, t->target_va + 1, t->title, 600, err, err_cap, NULL))
            return false;
    }
    snprintf(t->assignee, sizeof t->assignee, "%s", agent_id);
    t->status = TASK_IN_PROGRESS;
    t->updated_at = now_epoch();
    collab_agent_heartbeat(h, agent_id, AGENT_WORKING, t->target_va, t->id);
    h->rev++;
    return true;
}

bool collab_task_update(CollabHub *h, int task_id, const char *agent_id,
                        int new_status, const char *result, const char *handoff_to,
                        char *err, size_t err_cap) {
    CollabTask *t = collab_task_find(h, task_id);
    if (!t) {
        if (err && err_cap) snprintf(err, err_cap, "task #%d not found", task_id);
        return false;
    }
    if (new_status >= TASK_OPEN && new_status <= TASK_BLOCKED) t->status = new_status;
    if (result && result[0]) snprintf(t->result, sizeof t->result, "%s", result);
    if (handoff_to && handoff_to[0]) {
        char body[256];
        snprintf(t->assignee, sizeof t->assignee, "%s", handoff_to);
        if (t->status == TASK_DONE || t->status == TASK_IN_PROGRESS) t->status = TASK_REVIEW;
        snprintf(body, sizeof body, "Handed off task #%d (%s): %s", t->id, t->title,
                 t->result[0] ? t->result : "ready for review");
        collab_msg_send(h, agent_id ? agent_id : "human", handoff_to, "handoff", t->target_va, body);
    }
    if (t->status == TASK_DONE && t->target_va && agent_id && agent_id[0])
        collab_lock_release(h, agent_id, 0, t->target_va);
    t->updated_at = now_epoch();
    if (agent_id && agent_id[0])
        collab_agent_heartbeat(h, agent_id, t->status == TASK_DONE ? AGENT_IDLE : AGENT_WORKING,
                               t->target_va, t->status == TASK_DONE ? 0 : t->id);
    h->rev++;
    return true;
}

int collab_auto_plan(CollabHub *h, const BinaryTriage *tr, const DeobfResults *dr,
                     bool deobf_ran, const char *author) {
    int created = 0, i;
    if (!h || !tr) return 0;
    if (!author || !author[0]) author = "planner";

    /* Avoid duplicate tasks targeting same VA & title */
    if (tr->likely_packed || tr->rwx_sections > 0) {
        collab_task_create(h, "Audit packing & RWX memory layout",
                           "High-entropy or RWX sections detected; inspect unpacking stubs and entry flow.",
                           0, 3, 0, author, "");
        created++;
    }
    if (deobf_ran && dr) {
        for (i = 0; i < dr->nflats && i < 4; i++) {
            char title[96], desc[256];
            snprintf(title, sizeof title, "Unflatten dispatcher @ 0x%llx", (unsigned long long)dr->flats[i].func_addr);
            snprintf(desc, sizeof desc, "Recovered %d ordered blocks (%d dead). Verify state transitions and rename function.",
                     dr->flats[i].norder, dr->flats[i].ndead);
            collab_task_create(h, title, desc, dr->flats[i].func_addr, 3, 0, author, "");
            created++;
        }
        if (dr->nstrs > 0) {
            char desc[256];
            snprintf(desc, sizeof desc, "Verify %d recovered obfuscated string(s) (XOR/stack) and annotate call sites.", dr->nstrs);
            collab_task_create(h, "Audit recovered obfuscated strings", desc, dr->strs[0].va, 2, 0, author, "");
            created++;
        }
        if (dr->nhashes > 0) {
            char desc[256];
            snprintf(desc, sizeof desc, "Audit %d API hash site(s) and annotate resolved dynamic imports.", dr->nhashes);
            collab_task_create(h, "Resolve & label dynamic API hashes", desc, 0, 2, 0, author, "");
            created++;
        }
    }
    for (i = 0; i < tr->ntop_targets && i < 5; i++) {
        const TriageTarget *tt = &tr->top_targets[i];
        char title[96], desc[256], caps[128];
        int k, dup = 0;
        for (k = 0; k < h->ntasks; k++) if (h->tasks[k].target_va == tt->addr) { dup = 1; break; }
        if (dup) continue;
        intel_format_caps(tt->caps, caps, sizeof caps);
        snprintf(title, sizeof title, "Reverse %s (risk %d)", tt->name, tt->risk_score);
        snprintf(desc, sizeof desc, "Decompile, analyze xrefs (%d callers, %d callees, complexity %d), caps [%s], rename & record findings.",
                 tt->ncallers, tt->ncallees, tt->complexity, caps);
        collab_task_create(h, title, desc, tt->addr, tt->risk_score >= 60 ? 3 : 2, 0, author, "");
        created++;
    }
    if (created > 0) {
        collab_task_create(h, "Peer-review findings & commit Chronicle milestone",
                           "Verify open hypotheses, merge agent Chronicle timelines, and export final Markdown report.",
                           0, 1, 0, author, "");
        created++;
    }
    return created;
}

/* ---------------- annotations ---------------- */
bool collab_set_rename(CollabHub *h, uint64_t va, const char *name, const char *author) {
    int i;
    if (!h) return false;
    for (i = 0; i < h->nrenames; i++) {
        if (h->renames[i].va == va) {
            if (!name || !name[0]) {
                memmove(&h->renames[i], &h->renames[i + 1], (size_t)(h->nrenames - i - 1) * sizeof(CollabRename));
                h->nrenames--;
            } else {
                snprintf(h->renames[i].name, sizeof h->renames[0].name, "%s", name);
                snprintf(h->renames[i].author, sizeof h->renames[0].author, "%s", (author && author[0]) ? author : "human");
                h->renames[i].timestamp = now_epoch();
            }
            h->rev++;
            return true;
        }
    }
    if (!name || !name[0]) return true;
    if (h->nrenames >= h->rename_cap) {
        int nc = h->rename_cap ? h->rename_cap * 2 : 16;
        CollabRename *nr = (CollabRename *)realloc(h->renames, (size_t)nc * sizeof(CollabRename));
        if (!nr) return false;
        h->renames = nr; h->rename_cap = nc;
    }
    memset(&h->renames[h->nrenames], 0, sizeof(CollabRename));
    h->renames[h->nrenames].va = va;
    snprintf(h->renames[h->nrenames].name, sizeof h->renames[0].name, "%s", name);
    snprintf(h->renames[h->nrenames].author, sizeof h->renames[0].author, "%s", (author && author[0]) ? author : "human");
    h->renames[h->nrenames].timestamp = now_epoch();
    h->nrenames++;
    h->rev++;
    return true;
}

const char *collab_get_rename(const CollabHub *h, uint64_t va) {
    int i;
    if (!h) return NULL;
    for (i = 0; i < h->nrenames; i++)
        if (h->renames[i].va == va && h->renames[i].name[0]) return h->renames[i].name;
    return NULL;
}

bool collab_set_comment(CollabHub *h, uint64_t va, const char *text, const char *author) {
    int i;
    if (!h) return false;
    for (i = 0; i < h->ncomments; i++) {
        if (h->comments[i].va == va) {
            if (!text || !text[0]) {
                memmove(&h->comments[i], &h->comments[i + 1], (size_t)(h->ncomments - i - 1) * sizeof(CollabComment));
                h->ncomments--;
            } else {
                snprintf(h->comments[i].text, sizeof h->comments[0].text, "%s", text);
                snprintf(h->comments[i].author, sizeof h->comments[0].author, "%s", (author && author[0]) ? author : "human");
                h->comments[i].timestamp = now_epoch();
            }
            h->rev++;
            return true;
        }
    }
    if (!text || !text[0]) return true;
    if (h->ncomments >= h->comment_cap) {
        int nc = h->comment_cap ? h->comment_cap * 2 : 32;
        CollabComment *nc2 = (CollabComment *)realloc(h->comments, (size_t)nc * sizeof(CollabComment));
        if (!nc2) return false;
        h->comments = nc2; h->comment_cap = nc;
    }
    memset(&h->comments[h->ncomments], 0, sizeof(CollabComment));
    h->comments[h->ncomments].va = va;
    snprintf(h->comments[h->ncomments].text, sizeof h->comments[0].text, "%s", text);
    snprintf(h->comments[h->ncomments].author, sizeof h->comments[0].author, "%s", (author && author[0]) ? author : "human");
    h->comments[h->ncomments].timestamp = now_epoch();
    h->ncomments++;
    h->rev++;
    return true;
}

const char *collab_get_comment(const CollabHub *h, uint64_t va) {
    int i;
    if (!h) return NULL;
    for (i = 0; i < h->ncomments; i++)
        if (h->comments[i].va == va && h->comments[i].text[0]) return h->comments[i].text;
    return NULL;
}

bool collab_set_proto(CollabHub *h, uint64_t va, const char *sig, const char *author) {
    int i;
    if (!h) return false;
    for (i = 0; i < h->nprotos; i++) {
        if (h->protos[i].va == va) {
            if (!sig || !sig[0]) {
                memmove(&h->protos[i], &h->protos[i + 1], (size_t)(h->nprotos - i - 1) * sizeof(CollabProto));
                h->nprotos--;
            } else {
                snprintf(h->protos[i].sig, sizeof h->protos[0].sig, "%s", sig);
                snprintf(h->protos[i].author, sizeof h->protos[0].author, "%s", (author && author[0]) ? author : "human");
                h->protos[i].timestamp = now_epoch();
            }
            h->rev++;
            return true;
        }
    }
    if (!sig || !sig[0]) return true;
    if (h->nprotos >= h->proto_cap) {
        int nc = h->proto_cap ? h->proto_cap * 2 : 16;
        CollabProto *np = (CollabProto *)realloc(h->protos, (size_t)nc * sizeof(CollabProto));
        if (!np) return false;
        h->protos = np; h->proto_cap = nc;
    }
    memset(&h->protos[h->nprotos], 0, sizeof(CollabProto));
    h->protos[h->nprotos].va = va;
    snprintf(h->protos[h->nprotos].sig, sizeof h->protos[0].sig, "%s", sig);
    snprintf(h->protos[h->nprotos].author, sizeof h->protos[0].author, "%s", (author && author[0]) ? author : "human");
    h->protos[h->nprotos].timestamp = now_epoch();
    h->nprotos++;
    h->rev++;
    return true;
}

const char *collab_get_proto(const CollabHub *h, uint64_t va) {
    int i;
    if (!h) return NULL;
    for (i = 0; i < h->nprotos; i++)
        if (h->protos[i].va == va && h->protos[i].sig[0]) return h->protos[i].sig;
    return NULL;
}

/* ---------------- findings + peer review ---------------- */
CollabFinding *collab_finding_find(CollabHub *h, int id) {
    int i;
    if (!h || id <= 0) return NULL;
    for (i = 0; i < h->nfindings; i++) if (h->findings[i].id == id) return &h->findings[i];
    return NULL;
}

CollabFinding *collab_finding_add(CollabHub *h, uint64_t va, uint64_t len,
                                  const char *category, int severity, int confidence,
                                  const char *title, const char *detail, const char *author) {
    CollabFinding *f;
    if (!h || !title || !title[0]) return NULL;
    if (h->nfindings >= h->finding_cap) {
        int nc = h->finding_cap ? h->finding_cap * 2 : 16;
        CollabFinding *nf = (CollabFinding *)realloc(h->findings, (size_t)nc * sizeof(CollabFinding));
        if (!nf) return NULL;
        h->findings = nf; h->finding_cap = nc;
    }
    f = &h->findings[h->nfindings++];
    memset(f, 0, sizeof *f);
    f->id = h->next_finding_id++;
    f->va = va;
    f->len = len;
    snprintf(f->category, sizeof f->category, "%s", (category && category[0]) ? category : "note");
    f->severity = severity < 0 ? 0 : (severity > 4 ? 4 : severity);
    f->confidence = confidence < 0 ? 0 : (confidence > 100 ? 100 : confidence);
    f->status = FINDING_HYPOTHESIS;
    snprintf(f->title, sizeof f->title, "%s", title);
    snprintf(f->detail, sizeof f->detail, "%s", detail ? detail : "");
    snprintf(f->author, sizeof f->author, "%s", (author && author[0]) ? author : "human");
    f->timestamp = now_epoch();
    h->rev++;
    return f;
}

bool collab_finding_review(CollabHub *h, int id, const char *reviewer,
                           int new_status, int new_confidence, const char *note,
                           char *err, size_t err_cap) {
    CollabFinding *f = collab_finding_find(h, id);
    if (!f) {
        if (err && err_cap) snprintf(err, err_cap, "finding #%d not found", id);
        return false;
    }
    if (new_status >= FINDING_HYPOTHESIS && new_status <= FINDING_REJECTED) f->status = new_status;
    if (new_confidence >= 0 && new_confidence <= 100) f->confidence = new_confidence;
    snprintf(f->reviewed_by, sizeof f->reviewed_by, "%s", (reviewer && reviewer[0]) ? reviewer : "human");
    if (note) snprintf(f->review_note, sizeof f->review_note, "%s", note);
    h->rev++;
    return true;
}

/* ---------------- inter-agent message bus ---------------- */
CollabMsg *collab_msg_send(CollabHub *h, const char *from, const char *to,
                           const char *topic, uint64_t ref_va, const char *body) {
    CollabMsg *m;
    if (!h || !body || !body[0]) return NULL;
    if (h->nmsgs >= h->msg_cap) {
        int nc = h->msg_cap ? h->msg_cap * 2 : 32;
        CollabMsg *nm = (CollabMsg *)realloc(h->msgs, (size_t)nc * sizeof(CollabMsg));
        if (!nm) return NULL;
        h->msgs = nm; h->msg_cap = nc;
    }
    if (h->nmsgs >= 512) {
        memmove(&h->msgs[0], &h->msgs[128], (size_t)(h->nmsgs - 128) * sizeof(CollabMsg));
        h->nmsgs -= 128;
    }
    m = &h->msgs[h->nmsgs++];
    memset(m, 0, sizeof *m);
    m->seq = h->next_msg_seq++;
    snprintf(m->from, sizeof m->from, "%s", (from && from[0]) ? from : "human");
    snprintf(m->to, sizeof m->to, "%s", (to && to[0]) ? to : "*");
    snprintf(m->topic, sizeof m->topic, "%s", (topic && topic[0]) ? topic : "general");
    m->ref_va = ref_va;
    snprintf(m->body, sizeof m->body, "%s", body);
    m->timestamp = now_epoch();
    h->rev++;
    return m;
}

int collab_msg_unread(const CollabHub *h, const char *agent_id, const char *role, int since_seq) {
    int i, n = 0;
    char rtag[40];
    if (!h) return 0;
    snprintf(rtag, sizeof rtag, "@%s", (role && role[0]) ? role : "");
    for (i = 0; i < h->nmsgs; i++) {
        const CollabMsg *m = &h->msgs[i];
        if (m->seq <= since_seq) continue;
        if (agent_id && !strcmp(m->from, agent_id)) continue;
        if (!strcmp(m->to, "*") ||
            (agent_id && !strcmp(m->to, agent_id)) ||
            (role && role[0] && !strcmp(m->to, rtag)))
            n++;
    }
    return n;
}

/* ---------------- GUI remote-control queue ---------------- */
bool collab_gui_push(CollabHub *h, const CollabGuiCmd *cmd) {
    if (!h || !cmd) return false;
    if (h->ngui_cmds >= COLLAB_MAX_GUI_CMDS) {
        memmove(&h->gui_cmds[0], &h->gui_cmds[1], (COLLAB_MAX_GUI_CMDS - 1) * sizeof(CollabGuiCmd));
        h->ngui_cmds = COLLAB_MAX_GUI_CMDS - 1;
    }
    h->gui_cmds[h->ngui_cmds++] = *cmd;
    h->rev++;
    return true;
}

bool collab_gui_pop(CollabHub *h, CollabGuiCmd *out) {
    if (!h || !out || h->ngui_cmds <= 0) return false;
    *out = h->gui_cmds[0];
    memmove(&h->gui_cmds[0], &h->gui_cmds[1], (size_t)(h->ngui_cmds - 1) * sizeof(CollabGuiCmd));
    h->ngui_cmds--;
    return true;
}

/* ---------------- Chronicle snapshot bridge ---------------- */
bool collab_to_snapshot(const CollabHub *h, const ChronPatch *patches, int npatches,
                        const ChronMark *marks, int nmarks, ChronSnapshot *out) {
    int i;
    if (!h || !out) return false;
    chron_snapshot_init(out);
    if (npatches > 0 && patches) {
        out->patches = (ChronPatch *)malloc((size_t)npatches * sizeof(ChronPatch));
        if (!out->patches) goto fail;
        memcpy(out->patches, patches, (size_t)npatches * sizeof(ChronPatch));
        out->npatches = npatches;
    }
    if (nmarks > 0 && marks) {
        out->marks = (ChronMark *)malloc((size_t)nmarks * sizeof(ChronMark));
        if (!out->marks) goto fail;
        memcpy(out->marks, marks, (size_t)nmarks * sizeof(ChronMark));
        out->nmarks = nmarks;
    }
    if (h->nrenames > 0) {
        out->renames = (ChronRename *)calloc((size_t)h->nrenames, sizeof(ChronRename));
        if (!out->renames) goto fail;
        for (i = 0; i < h->nrenames; i++) {
            out->renames[i].va = h->renames[i].va;
            snprintf(out->renames[i].name, sizeof out->renames[0].name, "%s", h->renames[i].name);
            snprintf(out->renames[i].author, sizeof out->renames[0].author, "%s", h->renames[i].author);
        }
        out->nrenames = h->nrenames;
    }
    if (h->ncomments > 0) {
        out->comments = (ChronComment *)calloc((size_t)h->ncomments, sizeof(ChronComment));
        if (!out->comments) goto fail;
        for (i = 0; i < h->ncomments; i++) {
            out->comments[i].va = h->comments[i].va;
            snprintf(out->comments[i].text, sizeof out->comments[0].text, "%s", h->comments[i].text);
            snprintf(out->comments[i].author, sizeof out->comments[0].author, "%s", h->comments[i].author);
        }
        out->ncomments = h->ncomments;
    }
    if (h->nprotos > 0) {
        out->protos = (ChronProto *)calloc((size_t)h->nprotos, sizeof(ChronProto));
        if (!out->protos) goto fail;
        for (i = 0; i < h->nprotos; i++) {
            out->protos[i].va = h->protos[i].va;
            snprintf(out->protos[i].sig, sizeof out->protos[0].sig, "%s", h->protos[i].sig);
            snprintf(out->protos[i].author, sizeof out->protos[0].author, "%s", h->protos[i].author);
        }
        out->nprotos = h->nprotos;
    }
    if (h->nfindings > 0) {
        out->findings = (ChronFinding *)calloc((size_t)h->nfindings, sizeof(ChronFinding));
        if (!out->findings) goto fail;
        for (i = 0; i < h->nfindings; i++) {
            const CollabFinding *src = &h->findings[i];
            ChronFinding *dst = &out->findings[i];
            dst->id = src->id; dst->va = src->va; dst->len = src->len;
            snprintf(dst->category, sizeof dst->category, "%s", src->category);
            dst->severity = src->severity; dst->confidence = src->confidence; dst->status = src->status;
            snprintf(dst->title, sizeof dst->title, "%s", src->title);
            snprintf(dst->detail, sizeof dst->detail, "%s", src->detail);
            snprintf(dst->author, sizeof dst->author, "%s", src->author);
            snprintf(dst->reviewed_by, sizeof dst->reviewed_by, "%s", src->reviewed_by);
            snprintf(dst->review_note, sizeof dst->review_note, "%s", src->review_note);
        }
        out->nfindings = h->nfindings;
    }
    if (h->ntasks > 0) {
        out->tasks = (ChronTaskSnap *)calloc((size_t)h->ntasks, sizeof(ChronTaskSnap));
        if (!out->tasks) goto fail;
        for (i = 0; i < h->ntasks; i++) {
            const CollabTask *src = &h->tasks[i];
            ChronTaskSnap *dst = &out->tasks[i];
            dst->id = src->id; dst->target_va = src->target_va;
            dst->priority = src->priority; dst->status = src->status;
            snprintf(dst->title, sizeof dst->title, "%s", src->title);
            snprintf(dst->assignee, sizeof dst->assignee, "%s", src->assignee);
            snprintf(dst->result, sizeof dst->result, "%s", src->result);
        }
        out->ntasks = h->ntasks;
    }
    chron_snapshot_canonicalize(out);
    return true;
fail:
    chron_snapshot_free(out);
    return false;
}

void collab_apply_snapshot(CollabHub *h, const ChronSnapshot *snap) {
    int i;
    if (!h || !snap) return;
    h->nrenames = 0;
    h->ncomments = 0;
    h->nprotos = 0;
    h->nfindings = 0;
    h->ntasks = 0;
    for (i = 0; i < snap->nrenames; i++)
        collab_set_rename(h, snap->renames[i].va, snap->renames[i].name, snap->renames[i].author);
    for (i = 0; i < snap->ncomments; i++)
        collab_set_comment(h, snap->comments[i].va, snap->comments[i].text, snap->comments[i].author);
    for (i = 0; i < snap->nprotos; i++)
        collab_set_proto(h, snap->protos[i].va, snap->protos[i].sig, snap->protos[i].author);
    for (i = 0; i < snap->nfindings; i++) {
        const ChronFinding *sf = &snap->findings[i];
        CollabFinding *df = collab_finding_add(h, sf->va, sf->len, sf->category, sf->severity,
                                               sf->confidence, sf->title, sf->detail, sf->author);
        if (df) {
            df->id = sf->id;
            df->status = sf->status;
            snprintf(df->reviewed_by, sizeof df->reviewed_by, "%s", sf->reviewed_by);
            snprintf(df->review_note, sizeof df->review_note, "%s", sf->review_note);
            if (sf->id >= h->next_finding_id) h->next_finding_id = sf->id + 1;
        }
    }
    for (i = 0; i < snap->ntasks; i++) {
        const ChronTaskSnap *st = &snap->tasks[i];
        CollabTask *dt = collab_task_create(h, st->title, "", st->target_va, st->priority, 0, "chronicle", st->assignee);
        if (dt) {
            dt->id = st->id;
            dt->status = st->status;
            snprintf(dt->result, sizeof dt->result, "%s", st->result);
            if (st->id >= h->next_task_id) h->next_task_id = st->id + 1;
        }
    }
    h->rev++;
}

/* ---------------- cross-process session persistence ---------------- */
void collab_set_session_path(CollabHub *h, const char *path) {
    if (!h) return;
    snprintf(h->session_path, sizeof h->session_path, "%s", path ? path : "");
    h->session_mtime = 0;
}

bool collab_session_save(CollabHub *h) {
    JsonBuf jb;
    char tmp[600];
    FILE *f;
    struct stat st;
    int i;
    if (!h || !h->session_path[0]) return false;
    collab_prune_locks(h);
    jb_init(&jb);
    jb_obj_open(&jb);
    jb_kv_str(&jb, "format", "scalpel-collab-session-v1");
    jb_kv_u64(&jb, "rev", h->rev);
    jb_kv_i64(&jb, "next_task_id", h->next_task_id);
    jb_kv_i64(&jb, "next_finding_id", h->next_finding_id);
    jb_kv_i64(&jb, "next_lock_id", h->next_lock_id);
    jb_kv_i64(&jb, "next_msg_seq", h->next_msg_seq);

    jb_key(&jb, "agents"); jb_arr_open(&jb);
    for (i = 0; i < h->nagents; i++) {
        const CollabAgent *a = &h->agents[i];
        jb_obj_open(&jb);
        jb_kv_str(&jb, "id", a->id);
        jb_kv_str(&jb, "name", a->name);
        jb_kv_str(&jb, "role", a->role);
        jb_kv_str(&jb, "capabilities", a->capabilities);
        jb_kv_i64(&jb, "status", a->status);
        jb_kv_hex64(&jb, "focus_va", a->focus_va);
        jb_kv_i64(&jb, "current_task_id", a->current_task_id);
        jb_kv_i64(&jb, "last_seen", a->last_seen);
        jb_kv_i64(&jb, "actions", a->actions);
        jb_obj_close(&jb);
    }
    jb_arr_close(&jb);

    jb_key(&jb, "locks"); jb_arr_open(&jb);
    for (i = 0; i < h->nlocks; i++) {
        const CollabLock *l = &h->locks[i];
        jb_obj_open(&jb);
        jb_kv_i64(&jb, "id", l->id);
        jb_kv_str(&jb, "agent_id", l->agent_id);
        jb_kv_hex64(&jb, "start_va", l->start_va);
        jb_kv_hex64(&jb, "end_va", l->end_va);
        jb_kv_str(&jb, "reason", l->reason);
        jb_kv_i64(&jb, "expires_at", l->expires_at);
        jb_obj_close(&jb);
    }
    jb_arr_close(&jb);

    jb_key(&jb, "tasks"); jb_arr_open(&jb);
    for (i = 0; i < h->ntasks; i++) {
        const CollabTask *t = &h->tasks[i];
        jb_obj_open(&jb);
        jb_kv_i64(&jb, "id", t->id);
        jb_kv_str(&jb, "title", t->title);
        jb_kv_str(&jb, "desc", t->desc);
        jb_kv_hex64(&jb, "target_va", t->target_va);
        jb_kv_i64(&jb, "priority", t->priority);
        jb_kv_i64(&jb, "status", t->status);
        jb_kv_str(&jb, "assignee", t->assignee);
        jb_kv_str(&jb, "created_by", t->created_by);
        jb_kv_i64(&jb, "depends_on", t->depends_on);
        jb_kv_str(&jb, "result", t->result);
        jb_kv_i64(&jb, "created_at", t->created_at);
        jb_kv_i64(&jb, "updated_at", t->updated_at);
        jb_obj_close(&jb);
    }
    jb_arr_close(&jb);

    jb_key(&jb, "renames"); jb_arr_open(&jb);
    for (i = 0; i < h->nrenames; i++) {
        jb_obj_open(&jb);
        jb_kv_hex64(&jb, "va", h->renames[i].va);
        jb_kv_str(&jb, "name", h->renames[i].name);
        jb_kv_str(&jb, "author", h->renames[i].author);
        jb_kv_i64(&jb, "ts", h->renames[i].timestamp);
        jb_obj_close(&jb);
    }
    jb_arr_close(&jb);

    jb_key(&jb, "comments"); jb_arr_open(&jb);
    for (i = 0; i < h->ncomments; i++) {
        jb_obj_open(&jb);
        jb_kv_hex64(&jb, "va", h->comments[i].va);
        jb_kv_str(&jb, "text", h->comments[i].text);
        jb_kv_str(&jb, "author", h->comments[i].author);
        jb_kv_i64(&jb, "ts", h->comments[i].timestamp);
        jb_obj_close(&jb);
    }
    jb_arr_close(&jb);

    jb_key(&jb, "protos"); jb_arr_open(&jb);
    for (i = 0; i < h->nprotos; i++) {
        jb_obj_open(&jb);
        jb_kv_hex64(&jb, "va", h->protos[i].va);
        jb_kv_str(&jb, "sig", h->protos[i].sig);
        jb_kv_str(&jb, "author", h->protos[i].author);
        jb_kv_i64(&jb, "ts", h->protos[i].timestamp);
        jb_obj_close(&jb);
    }
    jb_arr_close(&jb);

    jb_key(&jb, "findings"); jb_arr_open(&jb);
    for (i = 0; i < h->nfindings; i++) {
        const CollabFinding *fn = &h->findings[i];
        jb_obj_open(&jb);
        jb_kv_i64(&jb, "id", fn->id);
        jb_kv_hex64(&jb, "va", fn->va);
        jb_kv_u64(&jb, "len", fn->len);
        jb_kv_str(&jb, "category", fn->category);
        jb_kv_i64(&jb, "severity", fn->severity);
        jb_kv_i64(&jb, "confidence", fn->confidence);
        jb_kv_i64(&jb, "status", fn->status);
        jb_kv_str(&jb, "title", fn->title);
        jb_kv_str(&jb, "detail", fn->detail);
        jb_kv_str(&jb, "author", fn->author);
        jb_kv_str(&jb, "reviewed_by", fn->reviewed_by);
        jb_kv_str(&jb, "review_note", fn->review_note);
        jb_kv_i64(&jb, "ts", fn->timestamp);
        jb_obj_close(&jb);
    }
    jb_arr_close(&jb);

    jb_key(&jb, "msgs"); jb_arr_open(&jb);
    for (i = 0; i < h->nmsgs; i++) {
        const CollabMsg *m = &h->msgs[i];
        jb_obj_open(&jb);
        jb_kv_i64(&jb, "seq", m->seq);
        jb_kv_str(&jb, "from", m->from);
        jb_kv_str(&jb, "to", m->to);
        jb_kv_str(&jb, "topic", m->topic);
        jb_kv_hex64(&jb, "ref_va", m->ref_va);
        jb_kv_str(&jb, "body", m->body);
        jb_kv_i64(&jb, "ts", m->timestamp);
        jb_obj_close(&jb);
    }
    jb_arr_close(&jb);

    jb_key(&jb, "chronicle");
    chron_export_bundle_json(&h->chron, &jb);
    jb_obj_close(&jb);

    if (jb.oom) { jb_free(&jb); return false; }
    snprintf(tmp, sizeof tmp, "%s.tmp", h->session_path);
    f = fopen(tmp, "wb");
    if (!f) { jb_free(&jb); return false; }
    if (jb.len > 0 && fwrite(jb_str_data(&jb), 1, jb.len, f) != jb.len) {
        fclose(f); remove(tmp); jb_free(&jb); return false;
    }
    jb_free(&jb);
    if (fclose(f) != 0) { remove(tmp); return false; }
    if (rename(tmp, h->session_path) != 0) {
        remove(h->session_path);
        if (rename(tmp, h->session_path) != 0) { remove(tmp); return false; }
    }
    if (stat(h->session_path, &st) == 0) h->session_mtime = (int64_t)st.st_mtime;
    return true;
}

bool collab_session_load(CollabHub *h) {
    FILE *f;
    long sz;
    char *buf;
    JsonVal *root;
    const JsonVal *arr, *ch;
    struct stat st;
    int i;
    if (!h || !h->session_path[0]) return false;
    f = fopen(h->session_path, "rb");
    if (!f) return false;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return false; }
    sz = ftell(f);
    if (sz <= 0 || sz > 64 * 1024 * 1024) { fclose(f); return false; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return false; }
    buf = (char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return false; }
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) { free(buf); fclose(f); return false; }
    buf[sz] = '\0';
    fclose(f);

    root = json_parse(buf, (size_t)sz, NULL, 0);
    free(buf);
    if (!root || root->type != JSON_OBJ) { json_free(root); return false; }
    if (strcmp(json_get_str(root, "format", ""), "scalpel-collab-session-v1")) {
        json_free(root);
        return false;
    }

    clear_dynamic(h);
    h->rev = json_get_u64(root, "rev", 0);
    h->next_task_id = (int)json_get_i64(root, "next_task_id", 1);
    h->next_finding_id = (int)json_get_i64(root, "next_finding_id", 1);
    h->next_lock_id = (int)json_get_i64(root, "next_lock_id", 1);
    h->next_msg_seq = (int)json_get_i64(root, "next_msg_seq", 1);

    arr = json_obj_get(root, "agents");
    if (arr && arr->type == JSON_ARR) {
        for (i = 0; i < arr->u.arr.count; i++) {
            const JsonVal *o = arr->u.arr.items[i];
            uint64_t fva = 0;
            CollabAgent *a;
            if (!o || o->type != JSON_OBJ) continue;
            json_get_addr(o, "focus_va", &fva);
            a = collab_agent_register(h, json_get_str(o, "id", ""), json_get_str(o, "name", ""),
                                      json_get_str(o, "role", "reverser"), json_get_str(o, "capabilities", ""), fva);
            if (a) {
                a->status = (int)json_get_i64(o, "status", AGENT_ACTIVE);
                a->current_task_id = (int)json_get_i64(o, "current_task_id", 0);
                a->last_seen = json_get_i64(o, "last_seen", now_epoch());
                a->actions = (int)json_get_i64(o, "actions", 0);
            }
        }
    }
    arr = json_obj_get(root, "locks");
    if (arr && arr->type == JSON_ARR) {
        for (i = 0; i < arr->u.arr.count; i++) {
            const JsonVal *o = arr->u.arr.items[i];
            uint64_t s = 0, e = 0;
            if (!o || o->type != JSON_OBJ) continue;
            json_get_addr(o, "start_va", &s);
            json_get_addr(o, "end_va", &e);
            if (h->nlocks >= h->lock_cap) {
                int nc = h->lock_cap ? h->lock_cap * 2 : 16;
                CollabLock *nl = (CollabLock *)realloc(h->locks, (size_t)nc * sizeof(CollabLock));
                if (!nl) break;
                h->locks = nl; h->lock_cap = nc;
            }
            {
                CollabLock *lk = &h->locks[h->nlocks++];
                memset(lk, 0, sizeof *lk);
                lk->id = (int)json_get_i64(o, "id", h->next_lock_id++);
                snprintf(lk->agent_id, sizeof lk->agent_id, "%s", json_get_str(o, "agent_id", ""));
                lk->start_va = s; lk->end_va = e;
                snprintf(lk->reason, sizeof lk->reason, "%s", json_get_str(o, "reason", ""));
                lk->expires_at = json_get_i64(o, "expires_at", 0);
            }
        }
    }
    arr = json_obj_get(root, "tasks");
    if (arr && arr->type == JSON_ARR) {
        for (i = 0; i < arr->u.arr.count; i++) {
            const JsonVal *o = arr->u.arr.items[i];
            uint64_t tva = 0;
            CollabTask *t;
            if (!o || o->type != JSON_OBJ) continue;
            json_get_addr(o, "target_va", &tva);
            t = collab_task_create(h, json_get_str(o, "title", ""), json_get_str(o, "desc", ""),
                                   tva, (int)json_get_i64(o, "priority", 1),
                                   (int)json_get_i64(o, "depends_on", 0),
                                   json_get_str(o, "created_by", "human"), json_get_str(o, "assignee", ""));
            if (t) {
                t->id = (int)json_get_i64(o, "id", t->id);
                t->status = (int)json_get_i64(o, "status", TASK_OPEN);
                snprintf(t->result, sizeof t->result, "%s", json_get_str(o, "result", ""));
                t->created_at = json_get_i64(o, "created_at", now_epoch());
                t->updated_at = json_get_i64(o, "updated_at", now_epoch());
                if (t->id >= h->next_task_id) h->next_task_id = t->id + 1;
            }
        }
    }
    arr = json_obj_get(root, "renames");
    if (arr && arr->type == JSON_ARR) {
        for (i = 0; i < arr->u.arr.count; i++) {
            const JsonVal *o = arr->u.arr.items[i];
            uint64_t va = 0;
            if (o && o->type == JSON_OBJ && json_get_addr(o, "va", &va))
                collab_set_rename(h, va, json_get_str(o, "name", ""), json_get_str(o, "author", "human"));
        }
    }
    arr = json_obj_get(root, "comments");
    if (arr && arr->type == JSON_ARR) {
        for (i = 0; i < arr->u.arr.count; i++) {
            const JsonVal *o = arr->u.arr.items[i];
            uint64_t va = 0;
            if (o && o->type == JSON_OBJ && json_get_addr(o, "va", &va))
                collab_set_comment(h, va, json_get_str(o, "text", ""), json_get_str(o, "author", "human"));
        }
    }
    arr = json_obj_get(root, "protos");
    if (arr && arr->type == JSON_ARR) {
        for (i = 0; i < arr->u.arr.count; i++) {
            const JsonVal *o = arr->u.arr.items[i];
            uint64_t va = 0;
            if (o && o->type == JSON_OBJ && json_get_addr(o, "va", &va))
                collab_set_proto(h, va, json_get_str(o, "sig", ""), json_get_str(o, "author", "human"));
        }
    }
    arr = json_obj_get(root, "findings");
    if (arr && arr->type == JSON_ARR) {
        for (i = 0; i < arr->u.arr.count; i++) {
            const JsonVal *o = arr->u.arr.items[i];
            uint64_t va = 0;
            CollabFinding *fn;
            if (!o || o->type != JSON_OBJ) continue;
            json_get_addr(o, "va", &va);
            fn = collab_finding_add(h, va, json_get_u64(o, "len", 0),
                                    json_get_str(o, "category", "note"),
                                    (int)json_get_i64(o, "severity", 0),
                                    (int)json_get_i64(o, "confidence", 50),
                                    json_get_str(o, "title", ""), json_get_str(o, "detail", ""),
                                    json_get_str(o, "author", "human"));
            if (fn) {
                fn->id = (int)json_get_i64(o, "id", fn->id);
                fn->status = (int)json_get_i64(o, "status", FINDING_HYPOTHESIS);
                snprintf(fn->reviewed_by, sizeof fn->reviewed_by, "%s", json_get_str(o, "reviewed_by", ""));
                snprintf(fn->review_note, sizeof fn->review_note, "%s", json_get_str(o, "review_note", ""));
                fn->timestamp = json_get_i64(o, "ts", now_epoch());
                if (fn->id >= h->next_finding_id) h->next_finding_id = fn->id + 1;
            }
        }
    }
    arr = json_obj_get(root, "msgs");
    if (arr && arr->type == JSON_ARR) {
        for (i = 0; i < arr->u.arr.count; i++) {
            const JsonVal *o = arr->u.arr.items[i];
            uint64_t rva = 0;
            CollabMsg *m;
            if (!o || o->type != JSON_OBJ) continue;
            json_get_addr(o, "ref_va", &rva);
            m = collab_msg_send(h, json_get_str(o, "from", "human"), json_get_str(o, "to", "*"),
                                json_get_str(o, "topic", "general"), rva, json_get_str(o, "body", ""));
            if (m) {
                m->seq = (int)json_get_i64(o, "seq", m->seq);
                m->timestamp = json_get_i64(o, "ts", now_epoch());
                if (m->seq >= h->next_msg_seq) h->next_msg_seq = m->seq + 1;
            }
        }
    }
    ch = json_obj_get(root, "chronicle");
    if (ch && ch->type == JSON_OBJ) {
        ChronSyncStats cst;
        chron_import_bundle_json(&h->chron, ch, "session", true, &cst);
    }
    json_free(root);
    if (stat(h->session_path, &st) == 0) h->session_mtime = (int64_t)st.st_mtime;
    return true;
}

bool collab_session_sync(CollabHub *h) {
    struct stat st;
    if (!h || !h->session_path[0]) return false;
    if (stat(h->session_path, &st) != 0) return false;
    if ((int64_t)st.st_mtime == h->session_mtime) return false;
    return collab_session_load(h);
}

/* ---------------- unified Markdown report ---------------- */
typedef struct { char *buf; size_t len, cap; } MdOut;
static void md_printf(MdOut *mo, const char *fmt, ...) {
    va_list ap;
    int w;
    if (!mo || !mo->buf || mo->len + 1 >= mo->cap) return;
    va_start(ap, fmt);
    w = vsnprintf(mo->buf + mo->len, mo->cap - mo->len, fmt, ap);
    va_end(ap);
    if (w > 0) {
        size_t avail = mo->cap - mo->len - 1;
        mo->len += (size_t)w < avail ? (size_t)w : avail;
    }
}

size_t collab_export_report_md(const CollabHub *h, const BinaryFile *b,
                               const BinaryTriage *tr, const DeobfResults *dr,
                               bool deobf_ran, char *out, size_t cap) {
    MdOut mo;
    int i;
    if (!h || !b || !out || cap < 64) return 0;
    out[0] = '\0';
    mo.buf = out; mo.len = 0; mo.cap = cap;

    md_printf(&mo, "# Scalpel Reverse Engineering & Multi-Agent Report\n\n");
    md_printf(&mo, "## Binary Overview\n");
    md_printf(&mo, "- **Target**: `%s`\n", b->path[0] ? b->path : "(in-memory / demo)");
    md_printf(&mo, "- **SHA-256**: `%s`\n", h->chron.binary_sha256[0] ? h->chron.binary_sha256 : "n/a");
    md_printf(&mo, "- **Format / Arch**: %s / %s (%zu bytes)\n",
              binary_format_name(b->format), binary_arch_name(b->arch), b->len);
    md_printf(&mo, "- **Entry / Image Base**: `0x%llx` / `0x%llx`\n",
              (unsigned long long)b->entry, (unsigned long long)b->image_base);
    if (b->build_id[0]) md_printf(&mo, "- **Build ID / UUID**: `%s`\n", b->build_id);
    if (b->pdb_path[0]) md_printf(&mo, "- **PDB**: `%s`\n", b->pdb_path);
    if (b->libs[0])     md_printf(&mo, "- **Linked Libraries**: %s\n", b->libs);

    if (tr) {
        md_printf(&mo, "\n## Security Triage & Posture\n");
        md_printf(&mo, "- **Verdict**: %s (Risk Score: **%d/100**)\n", tr->verdict, tr->overall_risk);
        md_printf(&mo, "- **Mitigations**: NX=%s | PIE/ASLR=%s | Canary=%s | RELRO=%s | Fortify=%s | CET=%s | CFG=%s | Signed=%s | Stripped=%s | RWX=%d%s%s\n",
                  tr->has_nx ? "yes" : "NO", tr->has_pie ? "yes" : "no",
                  tr->has_canary ? "yes" : "no",
                  tr->has_full_relro ? "full" : (tr->has_relro ? "partial" : "no"),
                  tr->has_fortify ? "yes" : "no", tr->has_cet ? "yes" : "no",
                  tr->has_cfg ? "yes" : "no",
                  tr->is_signed ? "yes" : "no", tr->is_stripped ? "yes" : "no",
                  tr->rwx_sections,
                  tr->elf_exec_stack ? " | **EXEC-STACK**" : "",
                  tr->entry_anomaly ? " | **ENTRY-ANOMALY**" : "");
        if (tr->import_hash[0])
            md_printf(&mo, "- **Import Hash (SHA-256)**: `%s`\n", tr->import_hash);
        if (tr->compiler_hint[0])
            md_printf(&mo, "- **Compiler / Toolchain**: `%s`\n", tr->compiler_hint);
        if (tr->pe_timestamp)
            md_printf(&mo, "- **PE TimeDateStamp**: `0x%08x` (DllChars `0x%04x`)\n", tr->pe_timestamp, tr->pe_dll_chars);
        if (tr->overlay_size > 0)
            md_printf(&mo, "- **Trailing Overlay**: %llu bytes @ `0x%llx` (entropy %.2f)\n",
                      (unsigned long long)tr->overlay_size, (unsigned long long)tr->overlay_off, tr->overlay_entropy);
        if (tr->packer_hint[0])
            md_printf(&mo, "- **Packer Hint**: `%s`\n", tr->packer_hint);
        md_printf(&mo, "- **Entropy**: avg %.2f, max %.2f (%s)\n",
                  tr->avg_entropy, tr->max_entropy, tr->likely_packed ? "LIKELY PACKED" : "normal");
        md_printf(&mo, "- **Scale**: %d functions, %d strings, %d xref edges, %d init/TLS section(s)\n",
                  tr->total_funcs, tr->total_strings, tr->total_xref_edges, tr->init_count);
        if (tr->ntop_targets > 0) {
            md_printf(&mo, "\n### Top Priority Targets\n");
            for (i = 0; i < tr->ntop_targets && i < 8; i++) {
                char cb[128];
                intel_format_caps(tr->top_targets[i].caps, cb, sizeof cb);
                md_printf(&mo, "- `0x%llx` **%s** — risk %d/100, complexity %d, callers %d, callees %d `[%s]`\n",
                          (unsigned long long)tr->top_targets[i].addr, tr->top_targets[i].name,
                          tr->top_targets[i].risk_score, tr->top_targets[i].complexity,
                          tr->top_targets[i].ncallers, tr->top_targets[i].ncallees, cb);
            }
        }
    }

    if (deobf_ran && dr && (dr->nstrs > 0 || dr->nflats > 0 || dr->nhashes > 0)) {
        md_printf(&mo, "\n## Deobfuscation Highlights\n");
        md_printf(&mo, "- Decoded strings: %d | Flattened functions: %d | API hashes: %d | Annotations: %d\n",
                  dr->nstrs, dr->nflats, dr->nhashes, dr->nannots);
        for (i = 0; i < dr->nstrs && i < 12; i++)
            md_printf(&mo, "  - String @ `0x%zx` (key `0x%02x`): `\"%s\"`\n",
                      dr->strs[i].off, dr->strs[i].key, dr->strs[i].text);
        for (i = 0; i < dr->nhashes && i < 12; i++)
            if (dr->hashes[i].resolved[0])
                md_printf(&mo, "  - API Hash `0x%08x` @ `0x%zx` -> `%s`\n",
                          dr->hashes[i].hash, dr->hashes[i].off, dr->hashes[i].resolved);
    }

    md_printf(&mo, "\n## Chronicle Spacetime Lineage\n");
    md_printf(&mo, "- **Active Timeline**: `%s` | **HEAD**: `%.12s` | **Commits**: %d | **Branches**: %d | **Tags**: %d | **Lamport Clock**: %llu\n",
              h->chron.head_branch[0] ? h->chron.head_branch : "(detached)",
              h->chron.head_commit[0] ? h->chron.head_commit : "(none)",
              h->chron.ncommits, h->chron.nbranches, h->chron.ntags,
              (unsigned long long)h->chron.lamport);
    for (i = 0; i < h->chron.nbranches; i++)
        md_printf(&mo, "  - Branch `%s` -> `%.12s` (owner: %s)\n",
                  h->chron.branches[i].name, h->chron.branches[i].tip, h->chron.branches[i].owner);

    if (h->nfindings > 0) {
        md_printf(&mo, "\n## Collaborative Findings (%d)\n", h->nfindings);
        for (i = 0; i < h->nfindings; i++) {
            const CollabFinding *fn = &h->findings[i];
            md_printf(&mo, "- **#%d [%s | %s | %d%%]** `%s` @ `0x%llx` (by `%s`): %s\n",
                      fn->id, collab_severity_name(fn->severity), collab_finding_status_name(fn->status),
                      fn->confidence, fn->category, (unsigned long long)fn->va, fn->author, fn->title);
            if (fn->detail[0]) md_printf(&mo, "  - %s\n", fn->detail);
            if (fn->reviewed_by[0])
                md_printf(&mo, "  - Reviewed by `%s`: %s\n", fn->reviewed_by, fn->review_note);
        }
    }

    if (h->nrenames > 0 || h->ncomments > 0 || h->nprotos > 0) {
        md_printf(&mo, "\n## Annotations (%d renames, %d prototypes, %d comments)\n",
                  h->nrenames, h->nprotos, h->ncomments);
        for (i = 0; i < h->nrenames; i++)
            md_printf(&mo, "- Rename `0x%llx` -> `%s` (by `%s`)\n",
                      (unsigned long long)h->renames[i].va, h->renames[i].name, h->renames[i].author);
        for (i = 0; i < h->nprotos; i++)
            md_printf(&mo, "- Prototype `0x%llx`: `%s` (by `%s`)\n",
                      (unsigned long long)h->protos[i].va, h->protos[i].sig, h->protos[i].author);
        for (i = 0; i < h->ncomments; i++)
            md_printf(&mo, "- Comment `0x%llx`: %s (by `%s`)\n",
                      (unsigned long long)h->comments[i].va, h->comments[i].text, h->comments[i].author);
    }

    if (h->ntasks > 0 || h->nagents > 0) {
        md_printf(&mo, "\n## Multi-Agent Roster & Task Board\n");
        for (i = 0; i < h->nagents; i++)
            md_printf(&mo, "- Agent `%s` (%s, role: %s, status: %s, focus: `0x%llx`, actions: %d)\n",
                      h->agents[i].id, h->agents[i].name, h->agents[i].role,
                      collab_agent_status_name(h->agents[i].status),
                      (unsigned long long)h->agents[i].focus_va, h->agents[i].actions);
        for (i = 0; i < h->ntasks; i++)
            md_printf(&mo, "- Task #%d `[%s]` P%d **%s** (assignee: `%s`%s%s)\n",
                      h->tasks[i].id, collab_task_status_name(h->tasks[i].status),
                      h->tasks[i].priority, h->tasks[i].title,
                      h->tasks[i].assignee[0] ? h->tasks[i].assignee : "unassigned",
                      h->tasks[i].result[0] ? " — " : "", h->tasks[i].result);
    }
    return mo.len;
}
