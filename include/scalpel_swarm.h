/* scalpel_swarm.h - Autonomous 8-phase reverse-engineering, malware hunting,
   secret/crypto/lock discovery, call-path reachability, sandboxed dynamic
   emulation, attack-chain synthesis & evidence-based audit swarm engine.
     1. Scout       - binary triage, mitigations (NX/PIE/Canary/RELRO/Fortify/CET),
                      packer/runtime/library fingerprint, init ctors, task plan
     2. Hunter      - 5 sweeps: secrets/keys/tokens/IOCs + auto-Base64 decode,
                      ALL crypto tables/OIDs/curves/HW-crypto/RC4, locks/mutexes/
                      pipes/atomics, deep payload/PEM/JSON carving, and xref-linked
                      function promotion
     3. Deobf       - stack strings (byte/dword/qword), XOR stubs/runs, multi-byte
                      XOR, ADD/SUB, API hashes, CFF, anti-debug + re-scans EVERY
                      decoded string for hidden keys/IOCs/commands!
     4. Correlator  - scans ALL functions for vuln sinks, format strings, auth/
                      license gates & computes entry->target call-path reachability
     5. Reverser    - deep function profiling, semantic auto-naming, prototypes,
                      annotations & region locks across up to 24 promoted targets
     6. Emulator    - sandboxed x86-64/ARM64 dynamic execution + unpack diffs +
                      re-scans ALL runtime-decrypted buffers for secrets & IOCs!
     7. Synthesizer - correlates multi-agent evidence into composite attack/
                      behavior chains with explicit evidence & confidence scoring
     8. Auditor     - evidence-based peer review (corroborates vs leaves speculative
                      hypotheses unverified), closes tasks, commits Chronicle + tag
   First-party C99, completely headless (no SDL). */
#ifndef SCALPEL_SWARM_H
#define SCALPEL_SWARM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct ScalpelState;

typedef enum {
    SWARM_IDLE = 0,
    SWARM_SCOUT,
    SWARM_HUNTER,
    SWARM_DEOBF,
    SWARM_CORRELATOR,
    SWARM_REVERSER,
    SWARM_EMULATOR,
    SWARM_SYNTHESIZER,
    SWARM_AUDITOR,
    SWARM_DONE
} SwarmPhase;

#define SWARM_MAX_CHAINS  12
#define SWARM_MAX_TARGETS 24

typedef struct {
    char     name[64];
    int      severity;     /* 0 info .. 4 crit */
    int      confidence;   /* 0..100 */
    uint64_t anchor_va;
    char     evidence[224];
} SwarmChain;

typedef struct {
    bool       auto_run;         /* automatically start on every binary open/drop */
    int        phase;            /* SwarmPhase */
    bool       paused;
    int        step_idx;         /* sub-step within current phase */
    int        done_steps;       /* completed progress steps */
    int        total_steps;      /* estimated total steps for progress bar */
    double     last_tick;        /* frame-pacing timestamp (seconds) */
    int        active_lock_id;   /* currently held lock by reverser, 0 = none */
    int        renames_done;
    int        comments_done;
    int        findings_done;
    int        keys_done;
    int        iocs_done;
    int        crypto_done;
    int        locks_done;
    int        embedded_done;
    int        vulns_done;
    int        dynamic_done;
    int        decoded_iocs_done;/* secrets/IOCs found inside deobf/base64/emu buffers! */
    int        b64_decoded_done;
    int        reachable_done;   /* findings with proven entry->target call path */
    int        chains_done;      /* composite attack/behavior chains synthesized */
    int        verified_done;    /* evidence-verified findings by Auditor */
    int        magic_done;       /* crypto/hash/VM magic constants discovered */
    int        fmt_vulns_done;   /* non-constant format-string risk sites */
    int        int_ovf_done;     /* mul/shl -> alloc integer-overflow patterns */
    int        overall_risk;     /* 0..100 synthesized risk score */
    uint64_t   overlay_off;      /* trailing overlay offset past last section */
    uint64_t   overlay_size;     /* trailing overlay length (0 = none) */
    char       import_hash[65];  /* SHA-256 of sorted/lowercased import names */
    char       runtime_fp[128];  /* detected runtime/compiler/packer/lib fingerprint */
    char       activity[160];    /* live human-readable action string */
    char       summary[192];     /* concise executive verdict when done */
    int        target_funcs[SWARM_MAX_TARGETS]; /* prioritized indices into sc->funcs */
    int        ntarget_funcs;
    SwarmChain chains[SWARM_MAX_CHAINS];
    int        nchains;
} SwarmState;

/* Arm the autonomous swarm for the currently loaded binary (non-destructive,
   zero heavy work until scalpel_swarm_tick or scalpel_swarm_run_all runs). */
void scalpel_swarm_start(struct ScalpelState *sc);

/* Restart the swarm from scratch on the current binary (re-runs all phases). */
void scalpel_swarm_restart(struct ScalpelState *sc);

/* Advance at most one autonomous agent step if pacing allows (`now_sec` is
   monotonic UI time; pass < 0 to step immediately without throttling).
   Returns true if work was performed this call. */
bool scalpel_swarm_tick(struct ScalpelState *sc, double now_sec);

/* Run all remaining autonomous phases to completion synchronously (useful for
   headless CLI, MCP, and tests). Returns total steps executed. */
int scalpel_swarm_run_all(struct ScalpelState *sc);

/* Reusable on-demand secret/IOC classifier (scans a text string; populates
   category/severity/kind/is_key and returns true if interesting). */
bool scalpel_classify_secret_ioc(const char *s, const char **out_cat,
                                 int *out_sev, const char **out_kind, bool *out_is_key);

/* Promote a function index into the swarm's priority target queue (deduplicated). */
void scalpel_swarm_promote_func(struct ScalpelState *sc, int fn_idx);

/* Progress in [0.0f, 1.0f]. */
float scalpel_swarm_progress(const SwarmState *sw);

/* Human-readable current phase label. */
const char *scalpel_swarm_phase_name(int phase);

#endif
