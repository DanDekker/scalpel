/* scalpel_swarm.h - Autonomous 5-agent reverse-engineering & malware hunting
   swarm engine. Runs non-blocking step-by-step on any loaded binary:
     1. Scout    - binary triage, mitigations, RWX/packing, dangerous imports
     2. Hunter   - IOCs (URLs/IPs/paths), secrets/keys, embedded payloads
                   (ELF/PE/Mach-O/ZIP/SQLite), crypto constants (AES/SHA/ChaCha)
     3. Deobf    - XOR/stack strings, API hash resolution, CFF, anti-debug traps
     4. Reverser - deep function profiling, vuln sinks, semantic auto-naming,
                   prototypes, and summary annotations with region locks
     5. Auditor  - peer verification of hypotheses + Chronicle checkpoint commit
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
    SWARM_REVERSER,
    SWARM_EMULATOR,
    SWARM_AUDITOR,
    SWARM_DONE
} SwarmPhase;

typedef struct {
    bool   auto_run;         /* automatically start on every binary open/drop */
    int    phase;            /* SwarmPhase */
    bool   paused;
    int    step_idx;         /* sub-step within current phase */
    int    done_steps;       /* completed progress steps */
    int    total_steps;      /* estimated total steps for progress bar */
    double last_tick;        /* frame-pacing timestamp (seconds) */
    int    active_lock_id;   /* currently held lock by reverser, 0 = none */
    int    renames_done;
    int    comments_done;
    int    findings_done;
    int    keys_done;
    int    iocs_done;
    int    crypto_done;
    int    locks_done;
    int    embedded_done;
    int    vulns_done;
    int    dynamic_done;
    char   runtime_fp[96];   /* detected runtime/compiler/packer fingerprint */
    char   activity[160];    /* live human-readable action string */
    char   summary[192];     /* concise executive verdict when done */
    int    target_funcs[16]; /* sorted indices into sc->funcs for Reverser/Emulator */
    int    ntarget_funcs;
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

/* Progress in [0.0f, 1.0f]. */
float scalpel_swarm_progress(const SwarmState *sw);

/* Human-readable current phase label. */
const char *scalpel_swarm_phase_name(int phase);

#endif
