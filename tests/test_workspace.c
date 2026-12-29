/* Windowless SDL regression tests for the unsaved-work prompt.
   Uses the real input and widget code without a window or GPU. */
#include "app_app.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;
#define CHECK(c) do { checks++; if (!(c)) { \
    printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; \
} } while (0)

static const char first[] = "tests/.tmp_ui_first.bin";
static const char second[] = "tests/.tmp_ui_second.bin";
static const char saved[] = "tests/.tmp_ui_saved.bin";
static const char rescue[] = "tests/.tmp_ui_recovered_workspace_copy.bin";
static const char recents[] = "tests/.tmp_ui_recents.txt";

static void frame(App *app, int click_x, int click_y) {
    Input in;
    app_poll_input(app, &in);
    if (click_x >= 0) {
        in.mx = click_x; in.my = click_y;
        in.pressed = in.released = true;
    }
    ui_begin_frame(&app->ui, &in, app->ui.time + 0.1);
    app_draw_frame(app);
    ui_end_frame(&app->ui);
}

static void key(App *app, SDL_Scancode code, SDL_Keymod mods) {
    SDL_Event ev = {0};
    ev.type = SDL_EVENT_KEY_DOWN;
    ev.key.scancode = code; ev.key.mod = mods;
    CHECK(SDL_PushEvent(&ev));
    frame(app, -1, -1);
}

static void drop(App *app, const char *path) {
    SDL_Event ev = {0};
    ev.type = SDL_EVENT_DROP_FILE;
    ev.drop.data = path;
    CHECK(SDL_PushEvent(&ev));
    frame(app, -1, -1);
}

static int disk_byte(const char *path) {
    FILE *f = fopen(path, "rb");
    int value = EOF;
    if (f) {
        if (fseek(f, 0x1000, SEEK_SET) == 0) value = fgetc(f);
        fclose(f);
    }
    return value;
}

static void test_quit_and_cancel(App *app) {
    SDL_Event text = {0}, quit = {0};
    ScalpelState *sc = &app->sc;
    key(app, SDL_SCANCODE_P, 0);
    /* The last typed byte and a close request arrive in one event batch. */
    text.type = SDL_EVENT_TEXT_INPUT; text.text.text = "90";
    quit.type = SDL_EVENT_WINDOW_CLOSE_REQUESTED;
    CHECK(SDL_PushEvent(&text) && SDL_PushEvent(&quit));
    frame(app, -1, -1);
    CHECK(app->running && app->change.confirming && app->change.kind == CHANGE_QUIT);
    CHECK(sc->dirty && sc->bin.data[0x1000] == 0x90 && sc->cursor == 0x1001);
    CHECK(app->change.choice == CHOICE_CANCEL);
    /* No clicks, patch text, page switches, or undo reach the editor. */
    text.text.text = "ff";
    CHECK(SDL_PushEvent(&text));
    frame(app, 38, 58); /* Patch toggle behind the dialog */
    key(app, SDL_SCANCODE_Z, SDL_KMOD_CTRL);
    key(app, SDL_SCANCODE_2, 0);
    drop(app, second);
    CHECK(sc->patch_mode && sc->cursor == 0x1001 && sc->nundo == 1 && sc->dirty);
    CHECK(app->page == PAGE_WORKSPACE && app->change.kind == CHANGE_QUIT);
    key(app, SDL_SCANCODE_ESCAPE, 0);
    CHECK(app->running && !app->change.confirming && sc->dirty);
    CHECK(!strcmp(sc->bin.path, first) && disk_byte(first) == 0x55);
    key(app, SDL_SCANCODE_O, SDL_KMOD_GUI);
    CHECK(app->ui.focused != 0);
    key(app, SDL_SCANCODE_Q, SDL_KMOD_GUI);
    CHECK(app->change.confirming);
    key(app, SDL_SCANCODE_RETURN, 0); /* safe default */
    CHECK(app->running && app->change.kind == CHANGE_NONE);
    CHECK(app->ui.focused != 0); /* Cancel returns to the path field. */
}

static void test_switch(App *app) {
    ScalpelState *sc = &app->sc;
    char long_path[sizeof sc->path_buf + 1];
    memset(long_path, 'x', sizeof long_path - 1);
    long_path[sizeof long_path - 1] = '\0';
    drop(app, long_path);
    CHECK(app->change.kind == CHANGE_NONE && !strcmp(sc->bin.path, first));
    CHECK(sc->dirty && strstr(sc->status, "too long"));
    drop(app, "tests/.tmp_ui_missing.bin");
    CHECK(app->change.confirming && app->change.kind == CHANGE_OPEN);
    key(app, SDL_SCANCODE_TAB, 0);
    CHECK(app->change.choice == CHOICE_DISCARD);
    key(app, SDL_SCANCODE_RETURN, 0);
    CHECK(app->change.kind == CHANGE_NONE && sc->dirty && sc->nundo == 1);
    CHECK(!strcmp(sc->bin.path, first) && strstr(sc->status, "open failed"));
    /* The toolbar names the proposed replacement, never the save target. */
    snprintf(sc->path_buf, sizeof sc->path_buf, "%s", second);
    key(app, SDL_SCANCODE_O, SDL_KMOD_CTRL);
    key(app, SDL_SCANCODE_RETURN, 0);
    CHECK(app->change.confirming && !strcmp(app->change.path, second));
    key(app, SDL_SCANCODE_S, SDL_KMOD_GUI);
    CHECK(!strcmp(sc->bin.path, second) && !sc->dirty && !sc->nundo);
    CHECK(disk_byte(first) == 0x90 && disk_byte(second) == 0x55);
    /* The next Save fails. Do not complete the pending quit. */
    scalpel_patch_byte(sc, 0x1000, 0x91);
    snprintf(sc->bin.path, sizeof sc->bin.path, "."); /* directory */
    key(app, SDL_SCANCODE_ESCAPE, 0);
    CHECK(app->change.confirming && app->change.kind == CHANGE_QUIT);
    key(app, SDL_SCANCODE_S, SDL_KMOD_CTRL);
    CHECK(app->running && app->change.confirming && app->change.save_failed && sc->dirty);
    CHECK(sc->bin.data[0x1000] == 0x91 && sc->nundo == 1);
    snprintf(sc->bin.path, sizeof sc->bin.path, "%s", second);
    key(app, SDL_SCANCODE_ESCAPE, 0);
    frame(app, 60, 18); /* File menu */
    CHECK(app->menu_open == 0 && sc->side_tab == SIDE_SECTIONS);
    frame(app, 180, 115); /* Revert overlaps the Functions tab */
    CHECK(app->change.kind == CHANGE_REVERT && sc->side_tab == SIDE_SECTIONS);
    CHECK(app->change.confirming && app->change.choice == CHOICE_CANCEL);
    key(app, SDL_SCANCODE_RIGHT, 0);
    key(app, SDL_SCANCODE_RETURN, 0);
    CHECK(!sc->dirty && sc->bin.data[0x1000] == 0x55 && !sc->nundo);
    drop(app, first);
    CHECK(!app->change.confirming && !strcmp(sc->bin.path, first));
}

static void test_recent(App *app) {
    ScalpelState *sc = &app->sc;
    int h = app->win_h;
    app->win_h = 800;
    app->page = PAGE_HOME;
    scalpel_patch_byte(sc, 0x1000, 0x93);
    CHECK(sc->nrecents == 2 && !strcmp(sc->recents[1], second));
    frame(app, 350, 597); /* second recent row */
    CHECK(app->change.confirming && !strcmp(app->change.path, second));
    key(app, SDL_SCANCODE_ESCAPE, 0);
    CHECK(app->page == PAGE_HOME && sc->dirty && !strcmp(sc->bin.path, first));
    CHECK(!strcmp(sc->recents[0], first));
    app->win_h = h;
    app->page = PAGE_WORKSPACE;
}

static void test_demo(App *app) {
    ScalpelState *sc = &app->sc;
    SDL_Event ev = {0};
    size_t cursor = sc->cursor;
    frame(app, 60, 18);
    frame(app, 160, 184); /* File > Load Demo overlaps the sidebar */
    CHECK(app->change.confirming && app->change.kind == CHANGE_DEMO && !sc->is_demo);
    CHECK(sc->cursor == cursor);
    key(app, SDL_SCANCODE_TAB, 0);
    key(app, SDL_SCANCODE_RETURN, 0);
    CHECK(sc->is_demo && !sc->dirty && disk_byte(first) == 0x90);
    scalpel_patch_byte(sc, 0x1000, 0x94);
    snprintf(sc->path_buf, sizeof sc->path_buf, "%s", second);
    key(app, SDL_SCANCODE_S, SDL_KMOD_CTRL);
    CHECK(app->change.kind == CHANGE_SAVE && app->change.choice == CHOICE_PATH);
    CHECK(!app->change.save_path[0] && !app->change.save_failed);
    key(app, SDL_SCANCODE_ESCAPE, 0);
    CHECK(sc->dirty && sc->is_demo && disk_byte(second) == 0x55);
    drop(app, second);
    CHECK(app->change.confirming && !app->change.save_path[0]);
    CHECK(app->change.choice == CHOICE_PATH);
    key(app, SDL_SCANCODE_RETURN, 0);
    CHECK(app->change.save_failed && sc->is_demo && sc->dirty);
    ev.type = SDL_EVENT_TEXT_INPUT; ev.text.text = second;
    CHECK(SDL_PushEvent(&ev));
    frame(app, -1, -1);
    CHECK(!strcmp(app->change.save_path, second) && sc->nundo == 1);
    key(app, SDL_SCANCODE_RETURN, 0);
    CHECK(app->change.save_failed && sc->dirty && disk_byte(second) == 0x55);
    app->change.save_path[0] = '\0';
    ev.text.text = saved;
    CHECK(SDL_PushEvent(&ev));
    key(app, SDL_SCANCODE_S, SDL_KMOD_CTRL); /* text and save in one frame */
    CHECK(!app->change.confirming && !strcmp(sc->bin.path, second) && !sc->dirty);
    CHECK(disk_byte(saved) == 0x94 && disk_byte(second) == 0x55);
    scalpel_patch_byte(sc, 0x1000, 0x95);
    ev.type = SDL_EVENT_QUIT;
    CHECK(SDL_PushEvent(&ev));
    frame(app, -1, -1);
    CHECK(app->change.confirming && app->running);
    /* Save button at the right edge of the centered 552px dialog. */
    frame(app, app->win_w / 2 + 224, app->win_h / 2 + 50);
    CHECK(!app->running && !sc->dirty && disk_byte(second) == 0x95);
}

/* A conflicting save must keep both versions available. Successful recovery
   moves the workspace to the new copy, including its undo history. */
static void test_save_recovery(App *app) {
    ScalpelState *sc = &app->sc;
    SDL_Event text = {0};
    char too_long[sizeof app->change.save_path + 1];
    FILE *f;
    app->running = true;
    CHECK(scalpel_open_path(sc, second));
    scalpel_patch_byte(sc, 0x1000, 0x99);
    f = fopen(second, "r+b");
    CHECK(f != NULL);
    if (!f) return;
    CHECK(!fseek(f, 0x1000, SEEK_SET) && fputc(0x97, f) == 0x97);
    CHECK(!fclose(f));
    key(app, SDL_SCANCODE_O, SDL_KMOD_GUI); /* Open field owns focus */
    key(app, SDL_SCANCODE_S, SDL_KMOD_GUI);
    CHECK(app->change.kind == CHANGE_SAVE && app->change.confirming);
    CHECK(app->change.save_failed && app->change.choice == CHOICE_PATH);
    CHECK(strstr(sc->status, "changed on disk") && sc->dirty && sc->nundo == 1);
    CHECK(disk_byte(second) == 0x97 && !strcmp(sc->bin.path, second));
    key(app, SDL_SCANCODE_TAB, 0);
    CHECK(app->change.choice == CHOICE_CANCEL);
    key(app, SDL_SCANCODE_TAB, 0);
    CHECK(app->change.choice == CHOICE_SAVE); /* no Discard on a standalone Save */
    key(app, SDL_SCANCODE_TAB, SDL_KMOD_SHIFT);
    CHECK(app->change.choice == CHOICE_CANCEL);
    key(app, SDL_SCANCODE_LEFT, 0);
    CHECK(app->change.choice == CHOICE_PATH);
    /* Never submit a partial filename, even when Enter arrives with it. */
    memset(too_long, 'a', sizeof too_long - 1);
    too_long[sizeof too_long - 1] = '\0';
    text.type = SDL_EVENT_TEXT_INPUT; text.text.text = too_long;
    CHECK(SDL_PushEvent(&text));
    key(app, SDL_SCANCODE_RETURN, 0);
    CHECK(app->change.path_invalid && !app->change.save_path[0] && sc->dirty);
    text.text.text = "one\ntwo";
    CHECK(SDL_PushEvent(&text));
    key(app, SDL_SCANCODE_RETURN, 0);
    CHECK(app->change.path_invalid && !app->change.save_path[0] && sc->dirty);
    text.text.text = "\xc3\xa9";
    CHECK(SDL_PushEvent(&text));
    frame(app, -1, -1);
    CHECK(!app->change.path_invalid && !strcmp(app->change.save_path, text.text.text));
    key(app, SDL_SCANCODE_BACKSPACE, 0);
    CHECK(!app->change.save_path[0]);
    text.text.text = rescue; /* more than 31 bytes, sent in one event */
    CHECK(SDL_PushEvent(&text));
    key(app, SDL_SCANCODE_RETURN, 0);
    CHECK(app->change.kind == CHANGE_NONE && !sc->dirty && sc->nundo == 1);
    CHECK(!strcmp(sc->bin.path, rescue) && !strcmp(sc->recents[0], rescue));
    CHECK(disk_byte(rescue) == 0x99 && disk_byte(second) == 0x97);
    key(app, SDL_SCANCODE_Z, SDL_KMOD_CTRL);
    CHECK(sc->dirty && sc->bin.data[0x1000] == 0x95);
    key(app, SDL_SCANCODE_S, SDL_KMOD_CTRL);
    CHECK(!sc->dirty && app->change.kind == CHANGE_NONE);
    CHECK(disk_byte(rescue) == 0x95 && disk_byte(second) == 0x97);
    key(app, SDL_SCANCODE_O, SDL_KMOD_CTRL);
    text.text.text = too_long + 1; /* fits the event buffer, exceeds path capacity */
    CHECK(SDL_PushEvent(&text));
    key(app, SDL_SCANCODE_RETURN, 0);
    CHECK(app->open_path_invalid && !strcmp(sc->path_buf, rescue) && sc->nundo == 0);
    key(app, SDL_SCANCODE_BACKSPACE, 0);
    CHECK(!app->open_path_invalid && strlen(sc->path_buf) == strlen(rescue) - 1);
    key(app, SDL_SCANCODE_ESCAPE, 0);
}

static void test_toolbar_input(App *app) {
    ScalpelState *sc = &app->sc;
    SDL_Event open = {0}, text = {0};
    sc->focus = FOCUS_HEX;
    sc->patch_mode = true;
    scalpel_goto_off(sc, 0x1000, false);
    sc->path_buf[0] = '\0';
    open.type = SDL_EVENT_KEY_DOWN;
    open.key.scancode = SDL_SCANCODE_O;
    open.key.mod = SDL_KMOD_CTRL;
    text.type = SDL_EVENT_TEXT_INPUT;
    text.text.text = "cafe.bin";
    CHECK(SDL_PushEvent(&open) && SDL_PushEvent(&text));
    frame(app, -1, -1);
    CHECK(app->ui.focused && !strcmp(sc->path_buf, "cafe.bin"));
    CHECK(!sc->dirty && sc->cursor == 0x1000 && sc->nibble_high);
    key(app, SDL_SCANCODE_S, SDL_KMOD_GUI);
    CHECK(app->ui.focused && !strcmp(sc->bin.path, rescue));
    CHECK(disk_byte(rescue) == 0x95);
    text.text.text = "beef";
    CHECK(SDL_PushEvent(&text));
    key(app, SDL_SCANCODE_ESCAPE, 0);
    CHECK(app->running && !app->ui.focused && !sc->dirty && sc->cursor == 0x1000);
    sc->path_buf[0] = '\0';
    CHECK(SDL_PushEvent(&text));
    frame(app, 140, 58); /* click the Open field and type in the same frame */
    CHECK(app->ui.focused && !strcmp(sc->path_buf, "beef"));
    CHECK(!sc->dirty && sc->cursor == 0x1000);
    CHECK(SDL_PushEvent(&text));
    sc->status[0] = '\0';
    frame(app, 428, 58); /* mouse Save takes focus away from the field */
    CHECK(!app->ui.focused && !sc->dirty && sc->cursor == 0x1000);
    CHECK(disk_byte(rescue) == 0x95 && strstr(sc->status, "saved"));
    text.text.text = "a5";
    CHECK(SDL_PushEvent(&text));
    key(app, SDL_SCANCODE_S, SDL_KMOD_CTRL);
    CHECK(!sc->dirty && sc->cursor == 0x1001 && disk_byte(rescue) == 0xa5);
    sc->patch_mode = false;
}

static void test_intel_agents_chronicle_gui(App *app) {
    ScalpelState *sc = &app->sc;
    /* Re-open clean first binary and render Intel + Agents + Chronicle pages */
    app->running = true;
    app->change = (PendingChange){0};
    CHECK(scalpel_load_demo(sc));
    app->page = PAGE_WORKSPACE;
    /* X switches sidebar to Xrefs; N opens inline rename bar; ; opens comment bar */
    key(app, SDL_SCANCODE_X, 0);
    CHECK(sc->side_tab == SIDE_XREFS);
    key(app, SDL_SCANCODE_N, 0);
    CHECK(sc->show_rename_bar);
    sc->show_rename_bar = false; app->ui.focused = 0;
    key(app, SDL_SCANCODE_SEMICOLON, 0);
    CHECK(sc->show_comment_bar);
    sc->show_comment_bar = false; app->ui.focused = 0;

    /* Key 4 -> Intel & Pseudocode page (both subtabs) */
    key(app, SDL_SCANCODE_4, 0);
    CHECK(app->page == PAGE_INTEL);
    sc->intel_subtab = 0; frame(app, -1, -1);
    CHECK(sc->intel_pseudo != NULL && sc->intel_pseudo[0] != '\0');
    sc->intel_subtab = 1; frame(app, -1, -1);

    /* Key 5 -> Agents & Chronicle Hub (all 3 subtabs) */
    key(app, SDL_SCANCODE_5, 0);
    CHECK(app->page == PAGE_AGENTS);
    collab_agent_register(&sc->collab, "ui-agent", "UI-Bot", "deobf", "xor", sc->bin.entry);
    collab_task_create(&sc->collab, "Inspect entry", "demo", sc->bin.entry, 2, 0, "human", "ui-agent");
    collab_finding_add(&sc->collab, sc->bin.entry, 4, "note", 1, 80, "Entry verified", "ok", "ui-agent");
    collab_msg_send(&sc->collab, "ui-agent", "*", "general", sc->bin.entry, "Hello human");
    sc->agents_subtab = 0; frame(app, -1, -1);
    sc->agents_subtab = 1; frame(app, -1, -1);
    sc->agents_subtab = 2; frame(app, -1, -1);

    /* Remote agent GUI control executes cleanly inside app_draw_frame */
    {
        CollabGuiCmd cmd = {0};
        cmd.kind = GUI_CMD_PAGE; cmd.ival = PAGE_GRAPH;
        collab_gui_push(&sc->collab, &cmd);
        frame(app, -1, -1);
        CHECK(app->page == PAGE_GRAPH);
    }

    /* Key 6/7/8 -> Help / Palette / Settings */
    key(app, SDL_SCANCODE_6, 0); CHECK(app->page == PAGE_HELP); frame(app, -1, -1);
    key(app, SDL_SCANCODE_7, 0); CHECK(app->page == PAGE_PALETTE); frame(app, -1, -1);
    key(app, SDL_SCANCODE_8, 0); CHECK(app->page == PAGE_SETTINGS); frame(app, -1, -1);
}

static void rclick(App *app, int x, int y) {
    Input in;
    app_poll_input(app, &in);
    in.mx = x; in.my = y;
    in.r_pressed = in.r_released = true;
    ui_begin_frame(&app->ui, &in, app->ui.time + 0.1);
    app_draw_frame(app);
    ui_end_frame(&app->ui);
}

static void wheel_at(App *app, int x, int y, int delta) {
    Input in;
    app_poll_input(app, &in);
    in.mx = x; in.my = y;
    in.wheel = delta;
    ui_begin_frame(&app->ui, &in, app->ui.time + 0.1);
    app_draw_frame(app);
    ui_end_frame(&app->ui);
}

static void test_command_palette_and_ux(App *app) {
    ScalpelState *sc = &app->sc;
    SDL_Event text = {0};
    int i;
    app->running = true;
    app->change = (PendingChange){0};
    CHECK(scalpel_load_demo(sc));
    app->page = PAGE_WORKSPACE;
    frame(app, -1, -1);

    /* 1. Ctrl+K opens Command Palette; fuzzy search "chron" -> Chronicle VCS */
    key(app, SDL_SCANCODE_K, SDL_KMOD_CTRL);
    CHECK(app->pal_open);
    text.type = SDL_EVENT_TEXT_INPUT; text.text.text = "chronicle";
    CHECK(SDL_PushEvent(&text));
    frame(app, -1, -1);
    CHECK(!strcmp(app->pal_query, "chronicle"));
    key(app, SDL_SCANCODE_RETURN, 0);
    CHECK(!app->pal_open && app->page == PAGE_AGENTS && sc->agents_subtab == 2);

    /* 2. Cmd+K direct hex VA jump ("0x...") -> Workspace at target VA */
    {
        char va_str[32];
        uint64_t target = sc->nfuncs > 1 ? sc->funcs[1].addr : sc->bin.entry;
        snprintf(va_str, sizeof va_str, "0x%llx", (unsigned long long)target);
        key(app, SDL_SCANCODE_K, SDL_KMOD_GUI);
        CHECK(app->pal_open);
        text.text.text = va_str;
        CHECK(SDL_PushEvent(&text));
        frame(app, -1, -1);
        key(app, SDL_SCANCODE_RETURN, 0);
        CHECK(!app->pal_open && app->page == PAGE_WORKSPACE);
    }

    /* 3. Esc dismisses Command Palette without quitting */
    key(app, SDL_SCANCODE_K, SDL_KMOD_CTRL);
    CHECK(app->pal_open);
    key(app, SDL_SCANCODE_ESCAPE, 0);
    CHECK(!app->pal_open && app->running && !app->change.confirming);

    /* 4. Inline rename & comment bars dismiss cleanly with Esc */
    key(app, SDL_SCANCODE_N, 0);
    CHECK(sc->show_rename_bar);
    key(app, SDL_SCANCODE_ESCAPE, 0);
    CHECK(!sc->show_rename_bar && app->running);
    key(app, SDL_SCANCODE_SEMICOLON, 0);
    CHECK(sc->show_comment_bar);
    key(app, SDL_SCANCODE_ESCAPE, 0);
    CHECK(!sc->show_comment_bar && app->running);

    /* 5. Right-click context menu on Disasm & Hex, dismiss via Esc and outside click */
    frame(app, -1, -1);
    rclick(app, (int)(sc->rect_dis.x + 80), (int)(sc->rect_dis.y + 60));
    CHECK(sc->ctx_open && !sc->ctx_from_hex);
    frame(app, -1, -1); /* draw overlay cleanly */
    key(app, SDL_SCANCODE_ESCAPE, 0);
    CHECK(!sc->ctx_open && app->running);

    rclick(app, (int)(sc->rect_hex.x + 120), (int)(sc->rect_hex.y + 92));
    CHECK(sc->ctx_open && sc->ctx_from_hex);
    frame(app, (int)(sc->rect_side.x + 20), (int)(sc->rect_side.y + 20)); /* click outside dismisses */
    CHECK(!sc->ctx_open);

    /* 6. CFG page: zoom buttons + minimap draw */
    app->page = PAGE_GRAPH;
    frame(app, -1, -1);
    {
        float z0 = sc->graph_zoom;
        key(app, SDL_SCANCODE_EQUALS, 0);
        CHECK(sc->graph_zoom > z0);
        key(app, SDL_SCANCODE_MINUS, 0);
        CHECK(sc->graph_zoom < z0 * 1.15f);
    }

    /* 7. Intel page: pseudocode scroll */
    app->page = PAGE_INTEL;
    sc->intel_subtab = 0;
    frame(app, -1, -1);
    wheel_at(app, app->win_w - 100, app->win_h / 2, -2);
    CHECK(sc->intel_scroll >= 0);

    /* 8. Agents page: Quick Connect card (0 agents) + scrollable tasks/findings + Chronicle merge DAG */
    app->page = PAGE_AGENTS;
    sc->swarm.paused = true; /* freeze swarm while testing 0-agent Quick Connect card */
    sc->collab.nagents = 0;
    sc->agents_subtab = 0;
    frame(app, -1, -1); /* exercises Quick Connect onboarding card */
    for (i = 0; i < 16; i++) {
        char ttl[48];
        snprintf(ttl, sizeof ttl, "Task %d", i);
        collab_task_create(&sc->collab, ttl, "ux-test", sc->bin.entry, i % 4, 0, "human", "");
    }
    wheel_at(app, app->win_w - 120, app->win_h / 2, -2);
    CHECK(sc->tasks_scroll > 0);

    sc->agents_subtab = 1;
    for (i = 0; i < 12; i++) {
        char ttl[48];
        snprintf(ttl, sizeof ttl, "Finding %d", i);
        collab_finding_add(&sc->collab, sc->bin.entry + (uint64_t)i, 4, "logic", 2, 80, ttl, "ux", "human");
    }
    frame(app, -1, -1);
    wheel_at(app, 200, app->win_h / 2, -2);
    CHECK(sc->findings_scroll > 0);

    /* Chronicle branch, commit, merge, and metro DAG rail scroll */
    {
        char err[128];
        ChronMergeResult mr;
        sc->agents_subtab = 2;
        CHECK(scalpel_chronicle_commit(sc, "human", "analyst", "c1", NULL));
        CHECK(chron_create_branch(&sc->collab.chron, "exp-ux", "HEAD", "human", "ux branch", err, sizeof err));
        CHECK(scalpel_chronicle_checkout(sc, "exp-ux", err, sizeof err));
        scalpel_set_comment(sc, sc->bin.entry, "branch note", "human");
        CHECK(scalpel_chronicle_commit(sc, "human", "analyst", "branch commit", NULL));
        CHECK(scalpel_chronicle_checkout(sc, "main", err, sizeof err));
        CHECK(scalpel_chronicle_merge(sc, "exp-ux", "human", "analyst", CHRON_MERGE_STRICT, "merge exp-ux", &mr));
        for (i = 0; i < 8; i++) {
            char cm[32];
            snprintf(cm, sizeof cm, "step %d", i);
            scalpel_chronicle_commit(sc, "human", "analyst", cm, NULL);
        }
        frame(app, -1, -1);
        wheel_at(app, app->win_w - 120, app->win_h / 2, -2);
        CHECK(sc->chron_scroll > 0);
    }

    /* 9. Drop-and-Go Autonomous Swarm + Wide 1280x800 Live Discoveries Dock + Drop Veil */
    {
        SDL_Event db = {0};
        int saved_w = app->win_w, saved_h = app->win_h;
        app->win_w = 1280; app->win_h = 800;
        app->page = PAGE_HOME;
        db.type = SDL_EVENT_DROP_BEGIN;
        CHECK(SDL_PushEvent(&db));
        frame(app, -1, -1);
        CHECK(app->drop_hover);
        drop(app, first); /* dropping on Home auto-routes to Inspect + launches swarm! */
        CHECK(!app->drop_hover && app->page == PAGE_WORKSPACE);
        CHECK(sc->swarm.auto_run && !sc->swarm.paused);
        /* Advance GUI frames until autonomous 6-agent swarm completes */
        for (i = 0; i < 40 && sc->swarm.phase != SWARM_DONE; i++) {
            app->ui.time += 0.15;
            frame(app, -1, -1);
        }
        CHECK(sc->swarm.phase == SWARM_DONE);
        CHECK(!sc->dirty);
        CHECK(sc->collab.nagents >= 5);
        CHECK(sc->collab.chron.ncommits >= 2);
        /* Render wide Live Discoveries Dock cleanly across all 4 filters */
        sc->show_swarm_rail = true;
        for (i = 0; i < 4; i++) { sc->swarm_filter = i; frame(app, -1, -1); }
        app->win_w = saved_w; app->win_h = saved_h;
    }
}

int main(void) {
    App app = {0};
    if (!getenv("SCALPEL_RECENTS_FILE") || strcmp(getenv("SCALPEL_RECENTS_FILE"), recents)) {
        fprintf(stderr, "Use make test-ui for isolated test paths.\n");
        return 1;
    }
    if (!SDL_Init(SDL_INIT_EVENTS)) return 1;
    remove(recents); remove(saved); remove(rescue);
    app.running = true; app.screen = SCREEN_SHELL; app.page = PAGE_WORKSPACE;
    app.win_w = 960; app.win_h = 600; app.menu_open = -1;
    app.theme = theme_light(); app.theme.font_scale = 1; app.gfx.theme = app.theme;
    ui_init(&app.ui, &app.gfx);
    scalpel_init(&app.sc, NULL);
    CHECK(app.sc.is_demo && binary_save(&app.sc.bin, first) && binary_save(&app.sc.bin, second));
    CHECK(scalpel_open_path(&app.sc, first));
    test_quit_and_cancel(&app);
    test_switch(&app);
    test_recent(&app);
    test_demo(&app);
    test_save_recovery(&app);
    test_toolbar_input(&app);
    test_intel_agents_chronicle_gui(&app);
    test_command_palette_and_ux(&app);
    scalpel_free(&app.sc);
    SDL_Quit();
    remove(first); remove(second); remove(saved); remove(rescue); remove(recents);
    printf("%s: %d workspace checks, %d failures\n", failures ? "FAIL" : "PASS", checks, failures);
    return failures ? 1 : 0;
}
