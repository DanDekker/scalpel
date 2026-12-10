/* app_app.h - application lifecycle & screens. First-party C99.
   Lifecycle: SPLASH -> SHELL (menu/tabs workspace). Scalpel keeps the
   template shell (splash, glass menus, palette/settings pages) and
   replaces the demo pages with the RE workspace owned by ScalpelState. */
#ifndef APP_APP_H
#define APP_APP_H

#include "app_ui.h"
#include "app_core.h"
#include "scalpel_state.h"
#include "scalpel_net.h"

#define APP_NAME "Scalpel"
#define APP_VERSION "2.0.0"

typedef enum { SCREEN_SPLASH = 0, SCREEN_SHELL } AppScreen;
typedef enum {
    PAGE_HOME = 0,
    PAGE_WORKSPACE,
    PAGE_GRAPH,
    PAGE_DEOBF,
    PAGE_INTEL,
    PAGE_AGENTS,
    PAGE_HELP,
    PAGE_PALETTE,
    PAGE_SETTINGS,
    PAGE_COUNT
} Page;

/* Resolve destructive requests after the frame's edits have been applied. */
typedef enum { CHANGE_NONE, CHANGE_OPEN, CHANGE_DEMO, CHANGE_REVERT, CHANGE_QUIT, CHANGE_SAVE } ChangeKind;
typedef enum { CHOICE_CANCEL, CHOICE_DISCARD, CHOICE_SAVE, CHOICE_PATH } ChangeChoice;
typedef struct {
    ChangeKind kind;
    Page destination;
    char path[512];       /* stable copy of the proposed Open target */
    char save_path[512];  /* independent destination for a new file */
    bool confirming, activate, need_path, save_failed, path_invalid;
    uint32_t return_focus; /* editor or field to resume on Cancel */
    ChangeChoice choice;
} PendingChange;

typedef struct App {
    SDL_Window *window;
    Gfx gfx;
    Ui ui;
    Theme theme;
    Arena arena;        /* frame-lifetime + loaded assets */
    bool running;
    int win_w, win_h;
    AppScreen screen;
    int shell_sized;    /* 0 while the small splash window is shown */
    double splash_t;    /* seconds since splash start */
    Page page;
    int menu_open;      /* -1 none, else 0=File 1=Edit 2=View 3=Analyze 4=Go 5=Help */
    double menu_open_t; /* ui.time when the menu opened (fade/slide) */
    char menu_action[64]; /* last menu action, shown as a toast */
    double menu_action_t; /* ui.time when the toast was set (auto-dismiss) */
    int last_page; /* stamps page switches (widget focus resets on switch) */
    bool light_mode;    /* false = dark theme, true = light theme */
    PendingChange change;
    bool open_path_invalid;
    ScalpelState sc;     /* RE workspace state (see scalpel_state.h) */
    McpHttpServer *mcp_srv; /* optional live embedded MCP + Chronicle HTTP hub */
    double last_session_sync; /* throttle cross-process session polling */
    /* Command Palette (Ctrl+K / Cmd+K) */
    bool pal_open;
    bool pal_focus;
    char pal_query[96];
    int  pal_sel;
    bool drop_hover; /* active drag-over file drop visual veil */
} App;

void app_request_change(App *app, ChangeKind kind, const char *path, Page destination);
/* These steps also run in the windowless SDL event tests. */
void app_poll_input(App *app, Input *in);
void app_draw_frame(App *app);
/* Start or stop the live embedded MCP + Chronicle HTTP server inside the GUI. */
bool app_mcp_toggle(App *app);
/* Execute any queued agent GUI control commands (goto/page/toast/etc.). */
void app_process_collab_cmds(App *app);

/* Creates window+renderer, runs SPLASH then SHELL until quit.
   `open_path` (may be NULL/"") is opened on startup; empty loads the
   built-in demo binary. Returns 0 on clean exit, 1 on init failure. */
int app_run(const char *open_path);
/* Extended entrypoint supporting shared multi-agent --session and live --listen MCP port. */
int app_run_ex(const char *open_path, const char *session_path, int listen_port);

#endif
