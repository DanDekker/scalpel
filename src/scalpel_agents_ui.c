/* scalpel_agents_ui.c - Multi-Agent Swarm Control Center & Chronicle
   Spacetime VCS GUI page (PAGE_AGENTS).
   Subtabs:
     0: Swarm & Tasks (live MCP hub, agent roster, region locks, task board)
     1: Findings & Feed (peer review queue, human-to-agent message bus)
     2: Chronicle VCS (branches/timelines, tags, commit DAG, time-travel
        checkout, 3-way semantic merge, portable .chron bundles)
   First-party C99. */
#include "scalpel_ui.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define AROW_H 20

static void atext(Gfx *g, Rect r, const char *s, Color c, int align, int scale) {
    char buf[512];
    size_t n;
    if (!s) return;
    n = strlen(s);
    if (n >= sizeof buf) n = sizeof buf - 1;
    memcpy(buf, s, n);
    buf[n] = '\0';
    while (n > 0 && gfx_text_width(buf, scale) > (int)r.w) buf[--n] = '\0';
    gfx_text_rect(g, r, buf, c, scale, align);
}

static bool amouse(Ui *ui, Rect r) {
    return rect_contains(r, (float)ui->input.mx, (float)ui->input.my);
}

static void draw_agents_vscroll(Ui *ui, Rect track, int *scroll, int visible, int total, int pane_id) {
    static int drag_pane = -1;
    Gfx *g = ui->gfx; Theme *th = ui->th;
    float frac, th_h, thumb_y;
    int max_s;
    if (!ui->input.down) drag_pane = -1;
    if (total <= visible || track.h < 20.0f) return;
    max_s = total - visible;
    if (*scroll < 0) *scroll = 0;
    if (*scroll > max_s) *scroll = max_s;
    frac = (float)visible / (float)total;
    th_h = track.h * frac;
    if (th_h < 22.0f) th_h = 22.0f;
    if (th_h > track.h) th_h = track.h;
    thumb_y = track.y + (max_s > 0 ? (float)(*scroll) / (float)max_s * (track.h - th_h) : 0.0f);
    gfx_fill_rounded(g, track, color_with_alpha(th->track, 160), color_rgba(0,0,0,0), 3);
    {
        Rect thumb = rect_make(track.x, thumb_y, track.w, th_h);
        bool hov = amouse(ui, track);
        bool dr = (drag_pane == pane_id);
        if (hov) { ui->hot = 1; ui_set_cursor(ui, UI_CUR_HAND); }
        gfx_fill_rounded(g, thumb, (hov || dr) ? th->accent : th->border_strong, color_rgba(0,0,0,0), 3);
        if (hov && ui->input.pressed) drag_pane = pane_id;
        if (dr && ui->input.down && track.h > th_h) {
            float t = ((float)ui->input.my - track.y - th_h * 0.5f) / (track.h - th_h);
            if (t < 0.0f) t = 0.0f;
            if (t > 1.0f) t = 1.0f;
            *scroll = (int)(t * (float)max_s + 0.5f);
        }
    }
}

static void copy_mcp_url(App *app) {
    char url[96];
    int port = app->mcp_srv ? mcp_http_port(app->mcp_srv) : (app->sc.mcp_port > 0 ? app->sc.mcp_port : 7777);
    snprintf(url, sizeof url, "http://127.0.0.1:%d/mcp", port);
    SDL_SetClipboardText(url);
    scalpel_set_status(&app->sc, "copied %s to clipboard", url);
}

static void draw_swarm_and_tasks(App *app, Rect body) {
    Ui *ui = &app->ui; Gfx *g = &app->gfx; Theme *th = &app->theme;
    ScalpelState *sc = &app->sc;
    CollabHub *h = &sc->collab;
    float left_w = body.w * 0.42f;
    Rect left = rect_make(body.x, body.y, left_w, body.h);
    Rect right = rect_make(body.x + left_w + 10, body.y, body.w - left_w - 10, body.h);
    char line[256];
    int i;

    collab_prune_locks(h);

    /* Left: Active Agents + Region Locks */
    gfx_fill_rounded(g, left, th->bg_raised, th->border, th->radius_sm);
    {
        float x = left.x + 12, y = left.y + 10, w = left.w - 24;
        snprintf(line, sizeof line, "CONNECTED AGENTS (%d) - click to jump to agent focus", h->nagents);
        atext(g, rect_make(x, y, w, 16), line, th->text_muted, 0, 1);
        y += 20;
        for (i = 0; i < h->nagents && y + AROW_H < left.y + left.h * 0.56f; i++) {
            const CollabAgent *a = &h->agents[i];
            Rect rr = rect_make(x, y, w, AROW_H - 1);
            bool hov = amouse(ui, rr);
            Color dot_col = a->status == AGENT_WORKING ? th->accent
                          : a->status == AGENT_ACTIVE ? th->ok
                          : a->status == AGENT_BLOCKED ? th->danger : th->text_disabled;
            if (hov) {
                ui->hot = 1; ui_set_cursor(ui, UI_CUR_HAND);
                ui_tooltip(ui, "Click to jump to this agent's current focus address");
                gfx_fill_rounded(g, rr, th->bg_hover, color_rgba(0,0,0,0), 4);
            }
            gfx_fill_rounded(g, rect_make(rr.x + 4, rr.y + 7, 5, 5), dot_col, color_rgba(0,0,0,0), 3);
            snprintf(line, sizeof line, "%-14s (%s)  0x%llx  %d ops",
                     a->name, a->role,
                     (unsigned long long)a->focus_va, a->actions);
            atext(g, rect_make(rr.x + 14, rr.y, rr.w - 18, rr.h), line,
                  hov ? th->text_primary : th->text_secondary, 0, 1);
            if (hov && ui->input.pressed && a->focus_va) {
                scalpel_goto_va(sc, a->focus_va);
                app->page = PAGE_WORKSPACE;
            }
            y += AROW_H;
        }
        if (h->nagents == 0) {
            float card_h = left.y + left.h * 0.56f - y - 6.0f;
            if (card_h > 122.0f) card_h = 122.0f;
            if (card_h >= 72.0f) {
                Rect qc = rect_make(x, y + 2, w, card_h);
                int port = app->mcp_srv ? mcp_http_port(app->mcp_srv) : (app->sc.mcp_port > 0 ? app->sc.mcp_port : 7777);
                Rect cbtn = rect_make(qc.x + qc.w - 110, qc.y + 8, 100, 22);
                bool chov = amouse(ui, cbtn);
                gfx_fill_rounded(g, qc, th->bg_panel, app->mcp_srv ? th->ok : th->border, 6);
                atext(g, rect_make(qc.x + 10, qc.y + 8, qc.w - 124, 16),
                      app->mcp_srv ? "QUICK CONNECT - MCP HUB LIVE" : "QUICK CONNECT AN AI AGENT",
                      app->mcp_srv ? th->ok : th->text_primary, 0, 1);
                gfx_fill_rounded(g, cbtn, chov ? th->bg_active : th->bg_raised, chov ? th->accent : th->border, 5);
                atext(g, cbtn, "Copy MCP URL", chov ? th->accent : th->text_secondary, 1, 1);
                if (chov) {
                    ui->hot = 1; ui_set_cursor(ui, UI_CUR_HAND);
                    ui_tooltip(ui, "Copy local Streamable HTTP MCP endpoint URL");
                    if (ui->input.pressed) copy_mcp_url(app);
                }
                snprintf(line, sizeof line, "Endpoint:  http://127.0.0.1:%d/mcp", port);
                atext(g, rect_make(qc.x + 10, qc.y + 32, qc.w - 20, 15), line, th->accent, 0, 1);
                atext(g, rect_make(qc.x + 10, qc.y + 50, qc.w - 20, 15),
                      "HTTP:   ./scalpel --mcp-http 7777 <binary>", th->text_secondary, 0, 1);
                if (card_h >= 94.0f)
                    atext(g, rect_make(qc.x + 10, qc.y + 68, qc.w - 20, 15),
                          "Stdio:  ./scalpel --mcp --session work.json <binary>", th->text_muted, 0, 1);
                if (card_h >= 112.0f)
                    atext(g, rect_make(qc.x + 10, qc.y + 88, qc.w - 20, 15),
                          app->mcp_srv ? "Point Claude, Gemini, or custom MCP agents at the URL above."
                                       : "Click Start MCP Hub above to accept live multi-agent connections.",
                          th->text_muted, 0, 1);
            } else {
                atext(g, rect_make(x + 4, y, w - 8, 16),
                      "No agents registered yet. Start MCP Hub or connect via --mcp --session.", th->text_muted, 0, 1);
            }
        }

        /* Active Locks */
        y = left.y + left.h * 0.58f;
        gfx_fill_rect(g, rect_make(x, y, w, 1), th->border); y += 8;
        snprintf(line, sizeof line, "ACTIVE REGION LOCKS (%d) - click to release", h->nlocks);
        atext(g, rect_make(x, y, w, 16), line, th->text_muted, 0, 1);
        y += 20;
        for (i = 0; i < h->nlocks && y + AROW_H < left.y + left.h - 8; i++) {
            const CollabLock *lk = &h->locks[i];
            Rect rr = rect_make(x, y, w, AROW_H - 1);
            bool hov = amouse(ui, rr);
            if (hov) {
                ui->hot = 1; ui_set_cursor(ui, UI_CUR_HAND);
                ui_tooltip(ui, "Click to force-release this region lock");
                gfx_fill_rounded(g, rr, th->bg_hover, color_rgba(0,0,0,0), 4);
            }
            snprintf(line, sizeof line, "#%d  %s  0x%llx..0x%llx  (%s)",
                     lk->id, lk->agent_id, (unsigned long long)lk->start_va,
                     (unsigned long long)lk->end_va, lk->reason);
            atext(g, rect_make(rr.x + 4, rr.y, rr.w - 8, rr.h), line, hov ? th->danger : th->warn, 0, 1);
            if (hov && ui->input.pressed) {
                collab_lock_release(h, "human", lk->id, 0);
                if (h->session_path[0]) collab_session_save(h);
                scalpel_set_status(sc, "released lock #%d", lk->id);
                break;
            }
            y += AROW_H;
        }
        if (h->nlocks == 0)
            atext(g, rect_make(x + 4, y, w - 8, 16), "No active region locks.", th->text_muted, 0, 1);
    }

    /* Right: Shared Task Board + Create Task */
    gfx_fill_rounded(g, right, th->bg_raised, th->border, th->radius_sm);
    {
        float x = right.x + 12, y = right.y + 10, w = right.w - 24;
        uint32_t tid_in;
        Rect list_r, sb_r;
        int visible, row;
        snprintf(line, sizeof line, "SHARED TASK BOARD (%d tasks) - click row to inspect, click status to toggle", h->ntasks);
        atext(g, rect_make(x, y, w, 16), line, th->text_muted, 0, 1);
        y += 22;

        ui_set_area(ui, rect_make(x, y, w, 30));
        ui_push_id(ui, "task-create");
        tid_in = ui_get_id(ui, "task-title");
        ui_text_input_ph(ui, "task-title", sc->task_title_buf, sizeof sc->task_title_buf, w - 110, "New task title (targets cursor VA)");
        if ((ui->input.enter && ui->focused == tid_in && sc->task_title_buf[0]) ||
            (ui_button_primary(ui, "Add Task") && sc->task_title_buf[0])) {
            uint64_t cva = 0;
            binary_off_to_va(&sc->bin, sc->cursor, &cva);
            collab_task_create(h, sc->task_title_buf, "Created from GUI", cva, 2, 0, "human", "");
            sc->task_title_buf[0] = '\0';
            if (h->session_path[0]) collab_session_save(h);
            ui->focused = 0;
        }
        ui_pop_id(ui);
        y += 38;
        gfx_fill_rect(g, rect_make(x, y, w, 1), th->border); y += 6;

        list_r = rect_make(x, y, w - 10, right.y + right.h - y - 8);
        sb_r = rect_make(x + w - 7, y, 7, list_r.h);
        visible = (int)(list_r.h / AROW_H);
        if (visible < 1) visible = 1;
        if (amouse(ui, right) && ui->input.wheel != 0)
            sc->tasks_scroll -= ui->input.wheel * 2;
        if (sc->tasks_scroll < 0) sc->tasks_scroll = 0;
        if (sc->tasks_scroll > h->ntasks - visible) sc->tasks_scroll = h->ntasks - visible;
        if (sc->tasks_scroll < 0) sc->tasks_scroll = 0;

        for (row = 0; row < visible && sc->tasks_scroll + row < h->ntasks; row++) {
            CollabTask *t = &h->tasks[sc->tasks_scroll + row];
            float ry = list_r.y + (float)(row * AROW_H);
            Rect rr = rect_make(list_r.x, ry, list_r.w - 74, AROW_H - 1);
            Rect btn = rect_make(list_r.x + list_r.w - 68, ry, 68, AROW_H - 1);
            bool hov = amouse(ui, rr), bhov = amouse(ui, btn);
            Color tc = t->status == TASK_DONE ? th->ok
                     : t->status == TASK_IN_PROGRESS ? th->accent
                     : t->status == TASK_BLOCKED ? th->danger
                     : t->priority >= 3 ? th->warn : th->text_disabled;
            if (hov) {
                ui->hot = 1; ui_set_cursor(ui, UI_CUR_HAND);
                ui_tooltip(ui, "Click to jump to task target in Intelligence view");
                gfx_fill_rounded(g, rr, th->bg_hover, color_rgba(0,0,0,0), 4);
            }
            gfx_fill_rounded(g, rect_make(rr.x + 4, rr.y + 7, 5, 5), tc, color_rgba(0,0,0,0), 3);
            snprintf(line, sizeof line, "%s", t->title);
            atext(g, rect_make(rr.x + 14, rr.y, rr.w - 150, rr.h), line,
                  t->status == TASK_DONE ? th->text_muted : (hov ? th->text_primary : th->text_secondary), 0, 1);
            snprintf(line, sizeof line, "%s  0x%llx",
                     t->assignee[0] ? t->assignee : "open", (unsigned long long)t->target_va);
            atext(g, rect_make(rr.x + rr.w - 134, rr.y, 128, rr.h), line, th->text_muted, 2, 1);
            if (hov && ui->input.pressed && t->target_va) {
                scalpel_goto_va(sc, t->target_va);
                app->page = PAGE_INTEL;
            }
            if (bhov) gfx_fill_rounded(g, btn, th->bg_hover, color_rgba(0,0,0,0), 4);
            atext(g, btn, t->status == TASK_DONE ? "Reopen" : "Done",
                  bhov ? th->text_primary : th->text_muted, 1, 1);
            if (bhov) {
                ui->hot = 1; ui_set_cursor(ui, UI_CUR_HAND);
                ui_tooltip(ui, t->status == TASK_DONE ? "Reopen task" : "Mark task complete");
            }
            if (bhov && ui->input.pressed) {
                t->status = (t->status == TASK_DONE) ? TASK_OPEN : TASK_DONE;
                if (h->session_path[0]) collab_session_save(h);
            }
        }
        draw_agents_vscroll(ui, sb_r, &sc->tasks_scroll, visible, h->ntasks, 1);
        if (h->ntasks == 0)
            atext(g, rect_make(x + 4, y, w - 8, 16),
                  "No tasks yet - press Auto-Plan above or add a task manually.", th->text_muted, 0, 1);
    }
}

static void draw_findings_and_feed(App *app, Rect body) {
    Ui *ui = &app->ui; Gfx *g = &app->gfx; Theme *th = &app->theme;
    ScalpelState *sc = &app->sc;
    CollabHub *h = &sc->collab;
    float left_w = body.w * 0.52f;
    Rect left = rect_make(body.x, body.y, left_w, body.h);
    Rect right = rect_make(body.x + left_w + 10, body.y, body.w - left_w - 10, body.h);
    char line[320];
    int i;

    /* Left: Collaborative Findings & Peer Verification */
    gfx_fill_rounded(g, left, th->bg_raised, th->border, th->radius_sm);
    {
        float x = left.x + 12, y = left.y + 10, w = left.w - 24;
        Rect list_r, sb_r;
        int visible, row;
        snprintf(line, sizeof line, "FINDINGS & PEER VERIFICATION (%d) - click to jump, Verify/Reject", h->nfindings);
        atext(g, rect_make(x, y, w, 16), line, th->text_muted, 0, 1);
        y += 22;
        list_r = rect_make(x, y, w - 10, left.y + left.h - y - 8);
        sb_r = rect_make(x + w - 7, y, 7, list_r.h);
        visible = (int)(list_r.h / 40.0f);
        if (visible < 1) visible = 1;
        if (amouse(ui, left) && ui->input.wheel != 0)
            sc->findings_scroll -= ui->input.wheel * 2;
        if (sc->findings_scroll < 0) sc->findings_scroll = 0;
        if (sc->findings_scroll > h->nfindings - visible) sc->findings_scroll = h->nfindings - visible;
        if (sc->findings_scroll < 0) sc->findings_scroll = 0;

        for (row = 0; row < visible && sc->findings_scroll + row < h->nfindings; row++) {
            CollabFinding *f = &h->findings[sc->findings_scroll + row];
            float ry = list_r.y + (float)(row * 40);
            Rect rr = rect_make(list_r.x, ry, list_r.w - 116, 36);
            Rect vb = rect_make(list_r.x + list_r.w - 110, ry + 6, 52, 22);
            Rect rb = rect_make(list_r.x + list_r.w - 54, ry + 6, 52, 22);
            bool hov = amouse(ui, rr), vhov = amouse(ui, vb), rhov = amouse(ui, rb);
            Color dot_col = f->status == FINDING_REJECTED ? th->text_disabled
                          : f->status == FINDING_VERIFIED ? th->ok
                          : f->severity >= 3 ? th->danger
                          : f->severity == 2 ? th->warn : th->text_muted;
            if (hov) {
                ui->hot = 1; ui_set_cursor(ui, UI_CUR_HAND);
                ui_tooltip(ui, "Click to jump to finding address in Workspace");
                gfx_fill_rounded(g, rr, th->bg_hover, color_rgba(0,0,0,0), 4);
            }
            gfx_fill_rounded(g, rect_make(rr.x + 4, rr.y + 8, 5, 5), dot_col, color_rgba(0,0,0,0), 3);
            atext(g, rect_make(rr.x + 14, rr.y + 2, rr.w - 18, 16), f->title,
                  f->status == FINDING_REJECTED ? th->text_disabled : th->text_primary, 0, 1);
            snprintf(line, sizeof line, "0x%llx  %s  %d%%  %s%s%s",
                     (unsigned long long)f->va, f->category, f->confidence, f->author,
                     f->reviewed_by[0] ? "  /" : "", f->reviewed_by);
            atext(g, rect_make(rr.x + 14, rr.y + 18, rr.w - 18, 15), line, th->text_muted, 0, 1);
            if (!hov && row + 1 < visible && sc->findings_scroll + row + 1 < h->nfindings)
                gfx_fill_rect(g, rect_make(rr.x + 14, ry + 38, list_r.w - 18, 1), th->border);
            if (hov && ui->input.pressed && f->va) {
                scalpel_goto_va(sc, f->va);
                app->page = PAGE_WORKSPACE;
            }
            if (vhov) gfx_fill_rounded(g, vb, th->bg_hover, color_rgba(0,0,0,0), 4);
            atext(g, vb, "Verify", vhov ? th->ok : th->text_muted, 1, 1);
            if (vhov) { ui->hot = 1; ui_set_cursor(ui, UI_CUR_HAND); ui_tooltip(ui, "Peer-verify this finding (95% confidence)"); }
            if (vhov && ui->input.pressed) {
                collab_finding_review(h, f->id, "human", FINDING_VERIFIED, 95, "verified in GUI", NULL, 0);
                if (h->session_path[0]) collab_session_save(h);
            }
            if (rhov) gfx_fill_rounded(g, rb, th->bg_hover, color_rgba(0,0,0,0), 4);
            atext(g, rb, "Reject", rhov ? th->danger : th->text_muted, 1, 1);
            if (rhov) { ui->hot = 1; ui_set_cursor(ui, UI_CUR_HAND); ui_tooltip(ui, "Reject this finding as false positive"); }
            if (rhov && ui->input.pressed) {
                collab_finding_review(h, f->id, "human", FINDING_REJECTED, 10, "rejected in GUI", NULL, 0);
                if (h->session_path[0]) collab_session_save(h);
            }
        }
        draw_agents_vscroll(ui, sb_r, &sc->findings_scroll, visible, h->nfindings, 2);
        if (h->nfindings == 0)
            atext(g, rect_make(x + 4, y, w - 8, 16), "No findings submitted yet.", th->text_muted, 0, 1);
    }

    /* Right: Live Agent Message Bus + Human Broadcast Box */
    gfx_fill_rounded(g, right, th->bg_raised, th->border, th->radius_sm);
    {
        float x = right.x + 12, y = right.y + 10, w = right.w - 24;
        float feed_h = right.h - 74;
        int visible = (int)(feed_h / 34.0f);
        int start;
        uint32_t mid;
        if (visible < 1) visible = 1;
        snprintf(line, sizeof line, "AGENT MESSAGE BUS (%d messages)", h->nmsgs);
        atext(g, rect_make(x, y, w, 16), line, th->text_muted, 0, 1);
        y += 22;
        start = h->nmsgs > visible ? h->nmsgs - visible : 0;
        for (i = start; i < h->nmsgs; i++) {
            const CollabMsg *m = &h->msgs[i];
            Rect mr = rect_make(x, y, w, 31);
            bool hov = amouse(ui, mr);
            if (hov) gfx_fill_rounded(g, mr, th->bg_hover, color_rgba(0,0,0,0), 4);
            if (hov && m->ref_va) {
                ui->hot = 1; ui_set_cursor(ui, UI_CUR_HAND);
                ui_tooltip(ui, "Click to jump to referenced address in Workspace");
            }
            snprintf(line, sizeof line, "%s -> %s  %s%s",
                     m->from, m->to, m->topic, m->ref_va ? "  @VA" : "");
            atext(g, rect_make(mr.x + 6, mr.y + 1, mr.w - 12, 14), line,
                  !strcmp(m->from, "human") ? th->accent : th->text_muted, 0, 1);
            atext(g, rect_make(mr.x + 6, mr.y + 15, mr.w - 12, 14), m->body, th->text_secondary, 0, 1);
            if (!hov && i + 1 < h->nmsgs)
                gfx_fill_rect(g, rect_make(mr.x + 6, mr.y + mr.h + 1, mr.w - 12, 1), th->border);
            if (hov && ui->input.pressed && m->ref_va) {
                scalpel_goto_va(sc, m->ref_va);
                app->page = PAGE_WORKSPACE;
            }
            y += 34;
        }
        if (h->nmsgs == 0)
            atext(g, rect_make(x + 4, y, w - 8, 16), "No messages yet - send a directive below.", th->text_muted, 0, 1);

        ui_set_area(ui, rect_make(x, right.y + right.h - 38, w, 30));
        ui_push_id(ui, "agent-chat");
        mid = ui_get_id(ui, "chat-in");
        ui_text_input_ph(ui, "chat-in", sc->agent_msg_buf, sizeof sc->agent_msg_buf, w - 72, "Broadcast directive to agents...");
        if ((ui->input.enter && ui->focused == mid && sc->agent_msg_buf[0]) ||
            (ui_button_primary(ui, "Send") && sc->agent_msg_buf[0])) {
            uint64_t cva = 0;
            binary_off_to_va(&sc->bin, sc->cursor, &cva);
            collab_msg_send(h, "human", "*", "directive", cva, sc->agent_msg_buf);
            sc->agent_msg_buf[0] = '\0';
            if (h->session_path[0]) collab_session_save(h);
            ui->focused = 0;
        }
        ui_pop_id(ui);
    }
}

static void draw_chronicle_view(App *app, Rect body) {
    Ui *ui = &app->ui; Gfx *g = &app->gfx; Theme *th = &app->theme;
    ScalpelState *sc = &app->sc;
    ChronRepo *r = &sc->collab.chron;
    float left_w = body.w * 0.38f;
    Rect left = rect_make(body.x, body.y, left_w, body.h);
    Rect right = rect_make(body.x + left_w + 10, body.y, body.w - left_w - 10, body.h);
    char line[320];
    int i;

    /* Left: Timelines (Branches), Milestones (Tags), Space Bundles */
    gfx_fill_rounded(g, left, th->bg_raised, th->border, th->radius_sm);
    {
        float x = left.x + 12, y = left.y + 10, w = left.w - 24;
        uint32_t bid;
        snprintf(line, sizeof line, "CHRONICLE TIMELINES (%d)  |  Lamport L%llu",
                 r->nbranches, (unsigned long long)r->lamport);
        atext(g, rect_make(x, y, w, 16), line, th->text_muted, 0, 1);
        y += 22;

        ui_set_area(ui, rect_make(x, y, w, 28));
        ui_push_id(ui, "chron-br");
        bid = ui_get_id(ui, "br-in");
        ui_text_input_ph(ui, "br-in", sc->chron_branch_buf, sizeof sc->chron_branch_buf, w - 74, "new timeline name");
        if ((ui->input.enter && ui->focused == bid && sc->chron_branch_buf[0]) ||
            (ui_button_primary(ui, "Fork") && sc->chron_branch_buf[0])) {
            char err[128];
            if (chron_create_branch(r, sc->chron_branch_buf, "HEAD", "human", "GUI timeline", err, sizeof err)) {
                scalpel_chronicle_checkout(sc, sc->chron_branch_buf, err, sizeof err);
                sc->chron_branch_buf[0] = '\0';
            } else {
                scalpel_set_status(sc, "Chronicle: %s", err);
            }
            ui->focused = 0;
        }
        if (ui->hot == ui_get_id(ui, "Fork")) ui_tooltip(ui, "Fork a new parallel Chronicle timeline from HEAD");
        ui_pop_id(ui);
        y += 36;

        for (i = 0; i < r->nbranches && y + 24 < left.y + left.h - 140; i++) {
            const ChronBranch *b = &r->branches[i];
            bool active = !strcmp(b->name, r->head_branch);
            Rect rr = rect_make(x, y, w - (active ? 4 : 114), 22);
            bool hov = amouse(ui, rr);
            gfx_fill_rounded(g, rr, active ? th->accent_soft : (hov ? th->bg_hover : th->bg_panel),
                             active ? th->accent : th->border, 4);
            snprintf(line, sizeof line, "%s%s  %.8s", active ? "* " : "  ", b->name, b->tip);
            atext(g, rect_make(rr.x + 5, rr.y, rr.w - 10, rr.h), line,
                  active ? th->accent : th->text_primary, 0, 1);
            if (!active) {
                Rect cb = rect_make(x + w - 108, y, 52, 22);
                Rect mb = rect_make(x + w - 52, y, 52, 22);
                bool chov = amouse(ui, cb), mhov = amouse(ui, mb);
                gfx_fill_rounded(g, cb, chov ? th->bg_active : th->bg_panel, th->border, 4);
                atext(g, cb, "Switch", th->text_secondary, 1, 1);
                if (chov) {
                    ui->hot = 1; ui_set_cursor(ui, UI_CUR_HAND);
                    ui_tooltip(ui, "Switch workspace to this timeline");
                }
                if (chov && ui->input.pressed) {
                    char err[128];
                    if (!scalpel_chronicle_checkout(sc, b->name, err, sizeof err))
                        scalpel_set_status(sc, "Chronicle: %s", err);
                }
                gfx_fill_rounded(g, mb, mhov ? th->bg_active : th->bg_panel, th->border, 4);
                atext(g, mb, "Merge", th->ok, 1, 1);
                if (mhov) {
                    ui->hot = 1; ui_set_cursor(ui, UI_CUR_HAND);
                    ui_tooltip(ui, "3-way semantic merge of this timeline into HEAD");
                }
                if (mhov && ui->input.pressed) {
                    ChronMergeResult mr;
                    if (!scalpel_chronicle_merge(sc, b->name, "human", "analyst", CHRON_MERGE_STRICT, "", &mr))
                        scalpel_set_status(sc, "Merge conflict: %s", mr.error);
                }
            }
            y += 25;
        }

        /* Space Bundle Export / Import */
        y = left.y + left.h - 122;
        gfx_fill_rect(g, rect_make(x, y, w, 1), th->border); y += 8;
        atext(g, rect_make(x, y, w, 15), "SPACE SYNC (CHRONICLE BUNDLE .chron)", th->text_muted, 0, 1);
        y += 18;
        snprintf(line, sizeof line, "Binary SHA-256: %.28s...", r->binary_sha256);
        atext(g, rect_make(x, y, w, 14), line, th->text_muted, 0, 1);
        y += 18;
        ui_set_area(ui, rect_make(x, y, w, 28));
        ui_push_id(ui, "chron-bundle");
        ui_text_input_ph(ui, "bun-in", sc->chron_bundle_buf, sizeof sc->chron_bundle_buf, w, "bundle path (e.g. work.chron)");
        ui_newline(ui, 34);
        if (ui_button(ui, "Export .chron")) {
            const char *p = sc->chron_bundle_buf[0] ? sc->chron_bundle_buf : "scalpel.chron";
            if (chron_save_file(r, p)) scalpel_set_status(sc, "exported Chronicle bundle -> %s", p);
            else scalpel_set_status(sc, "bundle export failed: %s", p);
        }
        if (ui->hot == ui_get_id(ui, "Export .chron")) ui_tooltip(ui, "Export full Chronicle DAG, timelines, and snapshots to a portable file");
        if (ui_button_ghost(ui, "Import .chron")) {
            const char *p = sc->chron_bundle_buf[0] ? sc->chron_bundle_buf : "scalpel.chron";
            if (chron_load_file(r, p)) {
                scalpel_set_status(sc, "imported Chronicle bundle <- %s (%d commits)", p, r->ncommits);
                if (sc->collab.session_path[0]) collab_session_save(&sc->collab);
            } else {
                scalpel_set_status(sc, "bundle import failed: %s", p);
            }
        }
        if (ui->hot == ui_get_id(ui, "Import .chron")) ui_tooltip(ui, "Import commits and timelines from a .chron bundle");
        ui_pop_id(ui);
    }

    /* Right: Commit Box + Causal Commit DAG Timeline (click any commit to time-travel!) */
    gfx_fill_rounded(g, right, th->bg_raised, th->border, th->radius_sm);
    {
        float x = right.x + 12, y = right.y + 10, w = right.w - 24;
        uint32_t cmid;
        int idxs[128], nlog;
        ChronSnapshot cur;
        ChronDiffSummary ds;
        int head_i = chron_resolve_ref(r, "HEAD");
        Rect list_r, sb_r;
        int visible, row;
        memset(&ds, 0, sizeof ds);
        if (scalpel_chronicle_capture(sc, &cur)) {
            ChronSnapshot empty; chron_snapshot_init(&empty);
            chron_diff_snapshots(head_i >= 0 ? &r->commits[head_i].snap : &empty, &cur, &ds, NULL);
            chron_snapshot_free(&cur);
        }
        snprintf(line, sizeof line, "TIMELINE: %s  HEAD %.12s  |  %d uncommitted change(s)",
                 r->head_branch[0] ? r->head_branch : "(DETACHED TIME-TRAVEL)",
                 r->head_commit[0] ? r->head_commit : "none", ds.total_changes);
        atext(g, rect_make(x, y, w, 16), line, ds.total_changes > 0 ? th->warn : th->ok, 0, 1);
        y += 18;
        /* Working-tree semantic diff breakdown strip */
        {
            char dline[256];
            int dp = ds.patches_added + ds.patches_modified + ds.patches_removed;
            int dr = ds.renames_added + ds.renames_modified + ds.renames_removed;
            int dc = ds.comments_added + ds.comments_modified + ds.comments_removed;
            int dpr = ds.protos_added + ds.protos_modified + ds.protos_removed;
            int dm = ds.marks_added + ds.marks_removed;
            int df = ds.findings_added + ds.findings_modified + ds.findings_removed;
            int dt = ds.tasks_added + ds.tasks_modified + ds.tasks_removed;
            if (ds.total_changes > 0) {
                snprintf(dline, sizeof dline,
                         "Pending diff: patches %d | renames %d | comments %d | protos %d | marks %d | findings %d | tasks %d",
                         dp, dr, dc, dpr, dm, df, dt);
                atext(g, rect_make(x, y, w, 14), dline, th->text_secondary, 0, 1);
            } else {
                atext(g, rect_make(x, y, w, 14), "Working tree clean - matches HEAD snapshot", th->text_muted, 0, 1);
            }
            y += 18;
        }

        ui_set_area(ui, rect_make(x, y, w, 28));
        ui_push_id(ui, "chron-commit");
        cmid = ui_get_id(ui, "cm-in");
        ui_text_input_ph(ui, "cm-in", sc->chron_msg_buf, sizeof sc->chron_msg_buf, w - 102, "Commit message (snapshot patches, renames, findings)...");
        if ((ui->input.enter && ui->focused == cmid && sc->chron_msg_buf[0]) ||
            ui_button_primary(ui, "Commit")) {
            const char *msg = sc->chron_msg_buf[0] ? sc->chron_msg_buf : "checkpoint";
            if (scalpel_chronicle_commit(sc, "human", "analyst", msg, NULL)) {
                sc->chron_msg_buf[0] = '\0';
                scalpel_set_status(sc, "Chronicle committed %.10s", r->head_commit);
            }
            ui->focused = 0;
        }
        if (ui->hot == ui_get_id(ui, "Commit")) ui_tooltip(ui, "Record a SHA-256 Chronicle snapshot of all patches, renames, comments, findings, and tasks");
        ui_pop_id(ui);
        y += 36;
        gfx_fill_rect(g, rect_make(x, y, w, 1), th->border); y += 6;
        atext(g, rect_make(x, y, w, 15), "CAUSAL COMMIT DAG (click any commit to time-travel checkout)", th->text_muted, 0, 1);
        y += 18;

        nlog = chron_log(r, "HEAD", idxs, 128);
        /* Show all commits if detached or multi-branch view is richer */
        if (nlog == 0 && r->ncommits > 0) {
            for (i = 0; i < r->ncommits && i < 128; i++) idxs[i] = r->ncommits - 1 - i;
            nlog = i;
        }
        list_r = rect_make(x, y, w - 10, right.y + right.h - y - 8);
        sb_r = rect_make(x + w - 7, y, 7, list_r.h);
        visible = (int)(list_r.h / 38.0f);
        if (visible < 1) visible = 1;
        if (amouse(ui, right) && ui->input.wheel != 0)
            sc->chron_scroll -= ui->input.wheel * 2;
        if (sc->chron_scroll < 0) sc->chron_scroll = 0;
        if (sc->chron_scroll > nlog - visible) sc->chron_scroll = nlog - visible;
        if (sc->chron_scroll < 0) sc->chron_scroll = 0;

        for (row = 0; row < visible && sc->chron_scroll + row < nlog; row++) {
            int log_pos = sc->chron_scroll + row;
            const ChronCommit *c = &r->commits[idxs[log_pos]];
            bool is_head = !strcmp(c->id, r->head_commit);
            bool is_merge = (c->parent2[0] != '\0');
            float ry = list_r.y + (float)(row * 38);
            float rail_x = list_r.x + 11.0f;
            float node_cy = ry + 17.0f;
            Rect rr = rect_make(list_r.x + 24.0f, ry, list_r.w - 24.0f, 34.0f);
            bool hov = amouse(ui, rr);

            /* Metro-style causal DAG rail on the left */
            if (log_pos > 0)
                gfx_fill_rect(g, rect_make(rail_x - 1.0f, ry - 4.0f, 2.0f, 21.0f), th->border_strong);
            if (log_pos + 1 < nlog)
                gfx_fill_rect(g, rect_make(rail_x - 1.0f, node_cy, 2.0f, 22.0f), th->border_strong);
            if (is_merge) {
                /* Secondary branch merge connector in ok green */
                gfx_fill_rect(g, rect_make(rail_x + 1.0f, node_cy - 1.0f, 8.0f, 2.0f), th->ok);
                gfx_fill_rect(g, rect_make(rail_x + 7.0f, node_cy, 2.0f, 16.0f), th->ok);
            }
            if (is_head) {
                gfx_fill_rounded(g, rect_make(rail_x - 6.0f, node_cy - 6.0f, 12.0f, 12.0f),
                                 th->bg_canvas, th->accent, 6);
                gfx_fill_rounded(g, rect_make(rail_x - 3.0f, node_cy - 3.0f, 6.0f, 6.0f),
                                 th->accent, color_rgba(0,0,0,0), 3);
            } else {
                Color nc = is_merge ? th->ok : (hov ? th->accent : th->text_muted);
                gfx_fill_rounded(g, rect_make(rail_x - 4.0f, node_cy - 4.0f, 8.0f, 8.0f),
                                 nc, color_rgba(0,0,0,0), 4);
            }

            if (is_head) gfx_fill_rounded(g, rr, th->bg_active, color_rgba(0,0,0,0), 5);
            else if (hov) gfx_fill_rounded(g, rr, th->bg_hover, color_rgba(0,0,0,0), 5);
            if (hov) {
                char ctip[160];
                ui->hot = 1; ui_set_cursor(ui, UI_CUR_HAND);
                if (is_head)
                    snprintf(ctip, sizeof ctip, "HEAD commit %.10s (Lamport L%llu)", c->id, (unsigned long long)c->lamport);
                else
                    snprintf(ctip, sizeof ctip, "Click to time-travel checkout %.10s (L%llu)", c->id, (unsigned long long)c->lamport);
                ui_tooltip(ui, ctip);
            }
            snprintf(line, sizeof line, "%s%.10s  %s%s  %s",
                     is_head ? "HEAD  " : "", c->id,
                     c->branch, is_merge ? " (merge)" : "", c->message);
            atext(g, rect_make(rr.x + 6, rr.y + 2, rr.w - 12, 16), line,
                  is_head ? th->text_primary : th->text_secondary, 0, 1);
            snprintf(line, sizeof line, "L%llu  %s  %d patches, %d renames, %d findings",
                     (unsigned long long)c->lamport, c->author,
                     c->snap.npatches, c->snap.nrenames, c->snap.nfindings);
            atext(g, rect_make(rr.x + 6, rr.y + 17, rr.w - 12, 14), line, th->text_muted, 0, 1);
            if (!is_head && !hov && row + 1 < visible && sc->chron_scroll + row + 1 < nlog)
                gfx_fill_rect(g, rect_make(rr.x + 6, rr.y + rr.h + 1, rr.w - 12, 1), th->border);
            if (hov && ui->input.pressed && !is_head) {
                char err[128];
                if (!scalpel_chronicle_checkout(sc, c->id, err, sizeof err))
                    scalpel_set_status(sc, "Time-travel failed: %s", err);
            }
        }
        draw_agents_vscroll(ui, sb_r, &sc->chron_scroll, visible, nlog, 3);
    }
}

void scalpel_draw_agents(App *app, Rect area) {
    Ui *ui = &app->ui; Gfx *g = &app->gfx; Theme *th = &app->theme;
    ScalpelState *sc = &app->sc;
    Rect body;
    char hdr[256];

    gfx_fill_rounded(g, area, th->bg_panel, th->border, th->radius_sm);

    atext(g, rect_make(area.x + 14, area.y + 8, 360, 20), "Autonomous Swarm & Chronicle", th->text_primary, 0, 2);
    if (app->mcp_srv) {
        snprintf(hdr, sizeof hdr, "MCP :%d  %s (%d)  %d agents  %d findings%s%s",
                 mcp_http_port(app->mcp_srv),
                 sc->collab.chron.head_branch[0] ? sc->collab.chron.head_branch : "detached",
                 sc->collab.chron.ncommits, sc->collab.nagents, sc->collab.nfindings,
                 sc->swarm.runtime_fp[0] ? "  " : "", sc->swarm.runtime_fp);
    } else {
        snprintf(hdr, sizeof hdr, "%s (%d)  %d agents  %d findings%s%s",
                 sc->collab.chron.head_branch[0] ? sc->collab.chron.head_branch : "detached",
                 sc->collab.chron.ncommits, sc->collab.nagents, sc->collab.nfindings,
                 sc->swarm.runtime_fp[0] ? "  " : "", sc->swarm.runtime_fp);
    }
    atext(g, rect_make(area.x + 14, area.y + 30, area.w - 28, 15), hdr,
          th->text_muted, 0, 1);

    /* Top bar: Autonomous Swarm + Subviews + MCP + Report */
    ui_set_area(ui, rect_make(area.x + 14, area.y + 50, area.w - 28, 30));
    ui_push_id(ui, "agents-bar");
    {
        bool active = (sc->swarm.phase != SWARM_IDLE && sc->swarm.phase != SWARM_DONE);
        const char *slbl = active ? (sc->swarm.paused ? "Resume Swarm" : "Pause Swarm") : "Re-run Swarm";
        if (ui_button(ui, slbl)) {
            if (active) sc->swarm.paused = !sc->swarm.paused;
            else scalpel_swarm_restart(sc);
        }
        if (ui->hot == ui_get_id(ui, slbl))
            ui_tooltip(ui, "Control the 8-phase autonomous RE swarm (Scout, Hunter, Deobf, Correlator, Reverser, Emulator, Synthesizer, Auditor)");
    }
    if ((sc->agents_subtab == 0 ? ui_button_primary : ui_button_ghost)(ui, "Swarm & Tasks")) sc->agents_subtab = 0;
    if (ui->hot == ui_get_id(ui, "Swarm & Tasks")) ui_tooltip(ui, "Connected agents, region locks, and shared task board");
    if ((sc->agents_subtab == 1 ? ui_button_primary : ui_button_ghost)(ui, "Findings & Feed")) sc->agents_subtab = 1;
    if (ui->hot == ui_get_id(ui, "Findings & Feed")) ui_tooltip(ui, "All discovered keys, crypto, locks, IOCs, dynamic traces, and live agent feed");
    if ((sc->agents_subtab == 2 ? ui_button_primary : ui_button_ghost)(ui, "Chronicle VCS")) sc->agents_subtab = 2;
    if (ui->hot == ui_get_id(ui, "Chronicle VCS")) ui_tooltip(ui, "Spacetime version control: timelines, commit DAG, time-travel, 3-way merge");
    {
        const char *mlbl = app->mcp_srv ? "Stop MCP" : "Start MCP";
        if (ui_button_ghost(ui, mlbl)) app_mcp_toggle(app);
        if (ui->hot == ui_get_id(ui, mlbl))
            ui_tooltip(ui, app->mcp_srv ? "Shut down local Streamable HTTP MCP server" : "Start live local MCP HTTP/SSE server for external AI agents");
    }
    if (app->mcp_srv) {
        if (ui_button_ghost(ui, "Copy URL")) copy_mcp_url(app);
        if (ui->hot == ui_get_id(ui, "Copy URL")) ui_tooltip(ui, "Copy http://127.0.0.1:<port>/mcp to clipboard");
    }
    if (ui_button_ghost(ui, "Export Report") && sc->loaded) {
        IntelCtx ic; BinaryTriage tr;
        char *md = (char *)malloc(131072);
        if (md) {
            FILE *f;
            size_t n;
            scalpel_intel_ctx(sc, &ic); intel_triage(&ic, &tr);
            n = collab_export_report_md(&sc->collab, &sc->bin, &tr, &sc->deobf, sc->deobf_ran, md, 131072);
            f = fopen("scalpel_report.md", "wb");
            if (f) { fwrite(md, 1, n, f); fclose(f); scalpel_set_status(sc, "exported report -> scalpel_report.md"); }
            free(md);
        }
    }
    if (ui->hot == ui_get_id(ui, "Export Report")) ui_tooltip(ui, "Export all discoveries, triage, and Chronicle state to scalpel_report.md");
    ui_pop_id(ui);

    body = rect_make(area.x + 10, area.y + 88, area.w - 20, area.h - 98);
    if (sc->agents_subtab == 0) draw_swarm_and_tasks(app, body);
    else if (sc->agents_subtab == 1) draw_findings_and_feed(app, body);
    else draw_chronicle_view(app, body);
}
