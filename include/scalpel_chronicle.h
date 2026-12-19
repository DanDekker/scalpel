/* scalpel_chronicle.h - Chronicle: Scalpel's proprietary content-addressed
   spacetime version control system for collaborative reverse engineering.
   Not Git - zero external tools or libraries. Pure first-party C99.
   Features:
     * First-party FIPS 180-4 SHA-256 content addressing for binaries & commits
     * Immutable causal DAG with Lamport logical clocks & merge commits (2 parents)
     * Timelines (branches), Milestones (tags), and full Time-Travel checkout
     * Semantic 3-way diff & 3-way merge for binary patches, renames, comments,
       prototypes, bookmarks, findings, and tasks with explicit conflict reporting
     * Portable Chronicle Bundles (.chron) & peer sync across space and time */
#ifndef SCALPEL_CHRONICLE_H
#define SCALPEL_CHRONICLE_H

#include "app_types.h"
#include "scalpel_json.h"

typedef struct {
    size_t  off;
    uint8_t orig;
    uint8_t val;
} ChronPatch;

typedef struct {
    uint64_t va;
    char     name[96];
    char     author[64];
} ChronRename;

typedef struct {
    uint64_t va;
    char     text[192];
    char     author[64];
} ChronComment;

typedef struct {
    uint64_t va;
    char     sig[160];
    char     author[64];
} ChronProto;

typedef struct {
    size_t off;
    char   note[64];
} ChronMark;

typedef struct {
    int      id;
    uint64_t va;
    uint64_t len;
    char     category[24];
    int      severity;   /* 0 info, 1 low, 2 med, 3 high, 4 crit */
    int      confidence; /* 0..100 */
    int      status;     /* 0 hypothesis, 1 verified, 2 disputed, 3 rejected */
    char     title[96];
    char     detail[256];
    char     author[64];
    char     reviewed_by[64];
    char     review_note[128];
} ChronFinding;

typedef struct {
    int      id;
    uint64_t target_va;
    int      priority;   /* 0 low .. 3 critical */
    int      status;     /* 0 open, 1 claimed, 2 in_progress, 3 review, 4 done, 5 blocked */
    char     title[96];
    char     assignee[64];
    char     result[160];
} ChronTaskSnap;

typedef struct {
    ChronPatch    *patches;  int npatches;
    ChronRename   *renames;  int nrenames;
    ChronComment  *comments; int ncomments;
    ChronProto    *protos;   int nprotos;
    ChronMark     *marks;    int nmarks;
    ChronFinding  *findings; int nfindings;
    ChronTaskSnap *tasks;    int ntasks;
} ChronSnapshot;

typedef struct {
    char          id[65];        /* SHA-256 hex digest */
    char          parent1[65];   /* "" for genesis commit */
    char          parent2[65];   /* "" unless merge commit */
    char          tree_hash[65]; /* canonical snapshot SHA-256 */
    char          branch[64];
    char          author[64];
    char          role[32];
    char          message[256];
    int64_t       timestamp;     /* Unix epoch seconds */
    uint64_t      lamport;       /* causal logical clock */
    uint64_t      focus_va;
    ChronSnapshot snap;
} ChronCommit;

typedef struct {
    char    name[64];
    char    tip[65];
    char    owner[64];
    char    desc[128];
    int64_t created_at;
} ChronBranch;

typedef struct {
    char    name[64];
    char    commit_id[65];
    char    author[64];
    char    note[128];
    int64_t created_at;
} ChronTag;

typedef struct {
    char         repo_id[33];
    char         binary_sha256[65];
    char         binary_name[128];
    char         head_branch[64]; /* "" when detached HEAD */
    char         head_commit[65]; /* "" when empty repo */
    uint64_t     lamport;
    ChronCommit *commits;  int ncommits, commit_cap;
    ChronBranch *branches; int nbranches, branch_cap;
    ChronTag    *tags;     int ntags, tag_cap;
} ChronRepo;

typedef struct {
    int patches_added, patches_modified, patches_removed;
    int renames_added, renames_modified, renames_removed;
    int comments_added, comments_modified, comments_removed;
    int protos_added, protos_modified, protos_removed;
    int marks_added, marks_removed;
    int findings_added, findings_modified, findings_removed;
    int tasks_added, tasks_modified, tasks_removed;
    int total_changes;
} ChronDiffSummary;

typedef enum {
    CHRON_MERGE_STRICT = 0, /* abort on any semantic conflict */
    CHRON_MERGE_OURS   = 1, /* prefer target/current branch on conflict */
    CHRON_MERGE_THEIRS = 2  /* prefer incoming branch on conflict */
} ChronMergeStrategy;

typedef enum {
    CONFLICT_PATCH   = 0,
    CONFLICT_RENAME  = 1,
    CONFLICT_COMMENT = 2,
    CONFLICT_PROTO   = 3,
    CONFLICT_FINDING = 4
} ChronConflictKind;

#define CHRON_MAX_CONFLICTS 32
typedef struct {
    int      kind; /* ChronConflictKind */
    uint64_t loc;  /* file offset (patch) or VA (rename/comment/proto) or id (finding) */
    char     ours[128];
    char     theirs[128];
} ChronConflict;

typedef struct {
    bool          ok;
    bool          fast_forward;
    bool          already_up_to_date;
    char          merge_commit_id[65];
    char          base_commit_id[65];
    int           nconflicts;
    ChronConflict conflicts[CHRON_MAX_CONFLICTS];
    char          error[160];
} ChronMergeResult;

typedef struct {
    int  commits_imported;
    int  commits_duplicate;
    int  branches_updated;
    int  branches_created;
    int  tags_imported;
    bool binary_mismatch;
    char error[160];
} ChronSyncStats;

/* First-party SHA-256 hex digest (out must hold >= 65 bytes). */
void chron_sha256_hex(const void *data, size_t len, char out[65]);

/* Snapshot lifecycle + canonicalization + hashing. */
void chron_snapshot_init(ChronSnapshot *s);
void chron_snapshot_free(ChronSnapshot *s);
bool chron_snapshot_clone(const ChronSnapshot *src, ChronSnapshot *dst);
void chron_snapshot_canonicalize(ChronSnapshot *s);
void chron_snapshot_hash(const ChronSnapshot *s, char out[65]);

/* Repo lifecycle. */
void chron_repo_init(ChronRepo *r, const uint8_t *bin_data, size_t bin_len, const char *bin_name);
void chron_repo_free(ChronRepo *r);

/* Resolve "HEAD", branch name, tag name, full SHA-256, or unique hex prefix
   (>= 4 chars) to commit array index, or -1 if not found / ambiguous. */
int chron_resolve_ref(const ChronRepo *r, const char *ref);
int chron_find_branch(const ChronRepo *r, const char *name);
int chron_find_tag(const ChronRepo *r, const char *name);
bool chron_is_ancestor(const ChronRepo *r, int anc_idx, int desc_idx);
int chron_lca(const ChronRepo *r, int idx_a, int idx_b);

/* Commit current snapshot onto HEAD (advances active branch if attached). */
bool chron_commit(ChronRepo *r, const ChronSnapshot *snap,
                  const char *author, const char *role, const char *message,
                  uint64_t focus_va, char out_id[65]);

/* Branches (timelines) & tags (milestones). */
bool chron_create_branch(ChronRepo *r, const char *name, const char *from_ref,
                         const char *owner, const char *desc, char *err, size_t err_cap);
bool chron_delete_branch(ChronRepo *r, const char *name, char *err, size_t err_cap);
bool chron_create_tag(ChronRepo *r, const char *name, const char *target_ref,
                      const char *author, const char *note, char *err, size_t err_cap);

/* Point HEAD at a branch, tag, or commit ID and copy that commit's snapshot to
   *out_snap (caller frees out_snap). Returns false if ref not found. */
bool chron_checkout(ChronRepo *r, const char *ref, ChronSnapshot *out_snap,
                    char *err, size_t err_cap);

/* Walk commit ancestry from `from_ref` (NULL/"HEAD" = HEAD) in reverse causal
   order (newest lamport/timestamp first). Writes commit indices into `out_idx`. */
int chron_log(const ChronRepo *r, const char *from_ref, int *out_idx, int max_out);

/* Semantic diff between two snapshots. */
void chron_diff_snapshots(const ChronSnapshot *a, const ChronSnapshot *b,
                          ChronDiffSummary *out, JsonBuf *details_json);

/* 3-way semantic merge of `source_ref` into current HEAD. If successful and
   `out_merged_snap` is non-NULL, populates the merged snapshot so the caller
   can immediately apply it to the live workspace. */
bool chron_merge(ChronRepo *r, const char *source_ref,
                 const char *author, const char *role,
                 ChronMergeStrategy strategy, const char *message,
                 ChronSnapshot *out_merged_snap, ChronMergeResult *res);

/* Serialization for Chronicle Bundles (.chron) and cross-space federation. */
void chron_export_bundle_json(const ChronRepo *r, JsonBuf *jb);
bool chron_import_bundle_json(ChronRepo *r, const JsonVal *root,
                              const char *peer_name, bool force_binary,
                              ChronSyncStats *stats);
bool chron_save_file(const ChronRepo *r, const char *path);
bool chron_load_file(ChronRepo *r, const char *path);

#endif
