/* scalpel_net.c - Non-blocking multi-client MCP HTTP (Streamable HTTP + SSE)
   and Chronicle Space Federation server. Pure first-party C99. */
#define _POSIX_C_SOURCE 200809L
#include "scalpel_net.h"
#include "scalpel_mcp.h"
#include "app_core.h"

#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET SockFd;
#define SOCK_INVALID INVALID_SOCKET
#define sock_close(s) closesocket(s)
static void sock_set_nonblock(SockFd s) { u_long m = 1; ioctlsocket(s, FIONBIO, &m); }
static bool sock_would_block(void) { int e = WSAGetLastError(); return e == WSAEWOULDBLOCK; }
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
typedef int SockFd;
#define SOCK_INVALID (-1)
#define sock_close(s) close(s)
static void sock_set_nonblock(SockFd s) {
    int fl = fcntl(s, F_GETFL, 0);
    if (fl >= 0) fcntl(s, F_SETFL, fl | O_NONBLOCK);
}
static bool sock_would_block(void) { return errno == EAGAIN || errno == EWOULDBLOCK; }
#endif

#define NET_MAX_CLIENTS 32
#define NET_MAX_REQ     (4u * 1024u * 1024u)

typedef struct {
    SockFd  fd;
    bool    active;
    bool    is_sse;
    char    session_id[40];
    char   *rbuf;
    size_t  rlen, rcap;
    double  last_active;
} NetClient;

struct McpHttpServer {
    SockFd    listen_fd;
    int       port;
    uint64_t  req_count;
    uint64_t  sess_seq;
    NetClient clients[NET_MAX_CLIENTS];
};

static volatile sig_atomic_t g_http_stop = 0;
static void on_sig(int sig) { (void)sig; g_http_stop = 1; }

static void client_reset(NetClient *c) {
    if (c->active && c->fd != SOCK_INVALID) sock_close(c->fd);
    free(c->rbuf);
    memset(c, 0, sizeof *c);
    c->fd = SOCK_INVALID;
}

static bool send_all(SockFd fd, const char *data, size_t len) {
    size_t off = 0;
    int tries = 0;
    while (off < len && tries < 200) {
#if defined(_WIN32)
        int n = send(fd, data + off, (int)(len - off), 0);
#else
        ssize_t n = send(fd, data + off, len - off, 0);
#endif
        if (n > 0) { off += (size_t)n; tries = 0; }
        else if (n < 0 && sock_would_block()) {
            fd_set wfds;
            struct timeval tv;
            FD_ZERO(&wfds); FD_SET(fd, &wfds);
            tv.tv_sec = 0; tv.tv_usec = 10000;
            select((int)fd + 1, NULL, &wfds, NULL, &tv);
            tries++;
        } else {
            return false;
        }
    }
    return off == len;
}

static void send_http(SockFd fd, int code, const char *status,
                      const char *ctype, const char *extra_hdr,
                      const char *body, size_t blen) {
    char hdr[1024];
    int n = snprintf(hdr, sizeof hdr,
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Type: %s\r\n"
                     "Content-Length: %zu\r\n"
                     "Access-Control-Allow-Origin: *\r\n"
                     "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
                     "Access-Control-Allow-Headers: Content-Type, Accept, Mcp-Session-Id\r\n"
                     "Access-Control-Expose-Headers: Mcp-Session-Id\r\n"
                     "Connection: close\r\n"
                     "%s"
                     "\r\n",
                     code, status, ctype, blen, extra_hdr ? extra_hdr : "");
    if (n > 0) send_all(fd, hdr, (size_t)n);
    if (body && blen > 0) send_all(fd, body, blen);
}

static bool find_header_val(const char *hdrs, size_t hlen, const char *key,
                            char *out, size_t cap) {
    size_t klen = strlen(key), i = 0;
    while (i < hlen) {
        size_t ls = i, le;
        while (i < hlen && hdrs[i] != '\n') i++;
        le = i;
        if (i < hlen && hdrs[i] == '\n') i++;
        if (le > ls && hdrs[le - 1] == '\r') le--;
        if (le - ls > klen + 1) {
            size_t k;
            bool match = true;
            for (k = 0; k < klen; k++) {
                if (tolower((unsigned char)hdrs[ls + k]) != tolower((unsigned char)key[k])) {
                    match = false; break;
                }
            }
            if (match && hdrs[ls + klen] == ':') {
                size_t vs = ls + klen + 1, vl;
                while (vs < le && (hdrs[vs] == ' ' || hdrs[vs] == '\t')) vs++;
                vl = le - vs;
                if (vl >= cap) vl = cap - 1;
                memcpy(out, hdrs + vs, vl);
                out[vl] = '\0';
                return true;
            }
        }
    }
    return false;
}

static void extract_query_param(const char *path, const char *key, char *out, size_t cap) {
    const char *q = strchr(path, '?');
    size_t klen = strlen(key);
    out[0] = '\0';
    if (!q) return;
    q++;
    while (*q) {
        const char *amp = strchr(q, '&');
        size_t seg = amp ? (size_t)(amp - q) : strlen(q);
        if (seg > klen + 1 && !strncmp(q, key, klen) && q[klen] == '=') {
            size_t vl = seg - (klen + 1);
            if (vl >= cap) vl = cap - 1;
            memcpy(out, q + klen + 1, vl);
            out[vl] = '\0';
            return;
        }
        if (!amp) break;
        q = amp + 1;
    }
}

static NetClient *find_sse_client(McpHttpServer *srv, const char *sid) {
    int i;
    if (!sid || !sid[0]) return NULL;
    for (i = 0; i < NET_MAX_CLIENTS; i++) {
        if (srv->clients[i].active && srv->clients[i].is_sse &&
            !strcmp(srv->clients[i].session_id, sid))
            return &srv->clients[i];
    }
    return NULL;
}

static bool handle_http_request(McpHttpServer *srv, NetClient *c, ScalpelState *sc,
                                const char *hdrs, size_t hlen,
                                const char *body, size_t blen) {
    char method[16], path[256], sid_hdr[64], extra[128];
    const char *p, *sp1, *sp2;
    size_t mlen, plen;
    method[0] = path[0] = sid_hdr[0] = extra[0] = '\0';

    p = hdrs;
    sp1 = (const char *)memchr(p, ' ', hlen);
    if (!sp1) { send_http(c->fd, 400, "Bad Request", "text/plain", "", "bad request", 11); return true; }
    mlen = (size_t)(sp1 - p);
    if (mlen >= sizeof method) mlen = sizeof method - 1;
    memcpy(method, p, mlen); method[mlen] = '\0';

    sp1++;
    sp2 = (const char *)memchr(sp1, ' ', hlen - (size_t)(sp1 - hdrs));
    if (!sp2) { send_http(c->fd, 400, "Bad Request", "text/plain", "", "bad request", 11); return true; }
    plen = (size_t)(sp2 - sp1);
    if (plen >= sizeof path) plen = sizeof path - 1;
    memcpy(path, sp1, plen); path[plen] = '\0';

    srv->req_count++;

    if (!strcmp(method, "OPTIONS")) {
        send_http(c->fd, 204, "No Content", "text/plain", "", "", 0);
        return true;
    }

    if (!strcmp(method, "GET") && (!strcmp(path, "/health") || !strcmp(path, "/status") || !strcmp(path, "/"))) {
        JsonBuf jb;
        jb_init(&jb);
        jb_obj_open(&jb);
        jb_kv_str(&jb, "service", "scalpel-mcp");
        jb_kv_str(&jb, "status", "ok");
        jb_kv_i64(&jb, "port", srv->port);
        jb_kv_u64(&jb, "requests", srv->req_count);
        jb_kv_i64(&jb, "sse_clients", mcp_http_sse_clients(srv));
        jb_kv_str(&jb, "binary", sc->is_demo ? "(demo)" : sc->bin.path);
        jb_kv_str(&jb, "binary_sha256", sc->collab.chron.binary_sha256);
        jb_kv_str(&jb, "chronicle_branch", sc->collab.chron.head_branch);
        jb_kv_str(&jb, "chronicle_head", sc->collab.chron.head_commit);
        jb_kv_i64(&jb, "chronicle_commits", sc->collab.chron.ncommits);
        jb_kv_i64(&jb, "agents", sc->collab.nagents);
        jb_kv_i64(&jb, "tasks", sc->collab.ntasks);
        jb_kv_i64(&jb, "findings", sc->collab.nfindings);
        jb_obj_close(&jb);
        send_http(c->fd, 200, "OK", "application/json", "", jb_str_data(&jb), jb.len);
        jb_free(&jb);
        return true;
    }

    /* MCP Streamable HTTP: POST /mcp */
    if (!strcmp(method, "POST") && (!strcmp(path, "/mcp") || !strncmp(path, "/mcp?", 5))) {
        JsonBuf resp;
        if (!find_header_val(hdrs, hlen, "Mcp-Session-Id", sid_hdr, sizeof sid_hdr) || !sid_hdr[0]) {
            srv->sess_seq++;
            snprintf(sid_hdr, sizeof sid_hdr, "scalpel-%llu", (unsigned long long)srv->sess_seq);
        }
        snprintf(extra, sizeof extra, "Mcp-Session-Id: %s\r\n", sid_hdr);
        jb_init(&resp);
        if (mcp_handle_json(sc, body, blen, &resp) && !resp.oom && resp.len > 0) {
            send_http(c->fd, 200, "OK", "application/json", extra, jb_str_data(&resp), resp.len);
        } else {
            send_http(c->fd, 202, "Accepted", "application/json", extra, "", 0);
        }
        jb_free(&resp);
        return true;
    }

    /* Legacy MCP HTTP+SSE: GET /sse */
    if (!strcmp(method, "GET") && (!strcmp(path, "/sse") || !strncmp(path, "/sse?", 5))) {
        char sse_hdr[512];
        int n;
        srv->sess_seq++;
        snprintf(c->session_id, sizeof c->session_id, "sse-%llu", (unsigned long long)srv->sess_seq);
        c->is_sse = true;
        n = snprintf(sse_hdr, sizeof sse_hdr,
                     "HTTP/1.1 200 OK\r\n"
                     "Content-Type: text/event-stream\r\n"
                     "Cache-Control: no-cache\r\n"
                     "Access-Control-Allow-Origin: *\r\n"
                     "Connection: keep-alive\r\n\r\n"
                     "event: endpoint\n"
                     "data: /message?sessionId=%s\n\n",
                     c->session_id);
        if (n > 0) send_all(c->fd, sse_hdr, (size_t)n);
        return false; /* keep socket open! */
    }

    /* Legacy MCP HTTP+SSE message endpoint: POST /message?sessionId=... */
    if (!strcmp(method, "POST") && !strncmp(path, "/message", 8)) {
        char sid[64];
        NetClient *sse;
        JsonBuf resp;
        extract_query_param(path, "sessionId", sid, sizeof sid);
        sse = find_sse_client(srv, sid);
        jb_init(&resp);
        if (mcp_handle_json(sc, body, blen, &resp) && !resp.oom && resp.len > 0) {
            if (sse) {
                char pre[] = "event: message\ndata: ";
                char suf[] = "\n\n";
                if (!send_all(sse->fd, pre, sizeof pre - 1) ||
                    !send_all(sse->fd, jb_str_data(&resp), resp.len) ||
                    !send_all(sse->fd, suf, sizeof suf - 1)) {
                    client_reset(sse);
                }
                send_http(c->fd, 202, "Accepted", "application/json", "", "{\"accepted\":true}", 17);
            } else {
                send_http(c->fd, 200, "OK", "application/json", "", jb_str_data(&resp), resp.len);
            }
        } else {
            send_http(c->fd, 202, "Accepted", "application/json", "", "", 0);
        }
        jb_free(&resp);
        return true;
    }

    /* Chronicle Space Federation: GET /chronicle/bundle */
    if (!strcmp(method, "GET") && !strncmp(path, "/chronicle/bundle", 17)) {
        JsonBuf jb;
        jb_init(&jb);
        chron_export_bundle_json(&sc->collab.chron, &jb);
        send_http(c->fd, 200, "OK", "application/json", "", jb_str_data(&jb), jb.len);
        jb_free(&jb);
        return true;
    }

    /* Chronicle Space Federation: POST /chronicle/sync */
    if (!strcmp(method, "POST") && !strncmp(path, "/chronicle/sync", 15)) {
        char peer[64];
        JsonVal *v;
        ChronSyncStats st;
        JsonBuf out;
        extract_query_param(path, "peer", peer, sizeof peer);
        if (!peer[0]) snprintf(peer, sizeof peer, "remote");
        memset(&st, 0, sizeof st);
        v = json_parse(body, blen, NULL, 0);
        jb_init(&out);
        if (!v || !chron_import_bundle_json(&sc->collab.chron, v, peer, false, &st)) {
            jb_obj_open(&out);
            jb_kv_bool(&out, "ok", false);
            jb_kv_str(&out, "error", st.error[0] ? st.error : "invalid Chronicle bundle");
            jb_kv_bool(&out, "binary_mismatch", st.binary_mismatch);
            jb_obj_close(&out);
            send_http(c->fd, 400, "Bad Request", "application/json", "", jb_str_data(&out), out.len);
        } else {
            sc->collab.rev++;
            if (sc->collab.session_path[0]) collab_session_save(&sc->collab);
            jb_obj_open(&out);
            jb_kv_bool(&out, "ok", true);
            jb_kv_i64(&out, "commits_imported", st.commits_imported);
            jb_kv_i64(&out, "commits_duplicate", st.commits_duplicate);
            jb_kv_i64(&out, "branches_updated", st.branches_updated);
            jb_kv_i64(&out, "branches_created", st.branches_created);
            jb_kv_i64(&out, "tags_imported", st.tags_imported);
            jb_key(&out, "bundle");
            chron_export_bundle_json(&sc->collab.chron, &out);
            jb_obj_close(&out);
            send_http(c->fd, 200, "OK", "application/json", "", jb_str_data(&out), out.len);
        }
        json_free(v);
        jb_free(&out);
        return true;
    }

    send_http(c->fd, 404, "Not Found", "application/json", "", "{\"error\":\"not found\"}", 21);
    return true;
}

McpHttpServer *mcp_http_start(int port, char *err, size_t err_cap) {
    McpHttpServer *srv;
    struct sockaddr_in addr;
    int opt = 1;
    socklen_t alen = sizeof addr;
#if defined(_WIN32)
    static bool wsa_done = false;
    if (!wsa_done) { WSADATA wd; WSAStartup(MAKEWORD(2, 2), &wd); wsa_done = true; }
#endif
    if (err && err_cap) err[0] = '\0';
    srv = (McpHttpServer *)calloc(1, sizeof(McpHttpServer));
    if (!srv) { if (err && err_cap) snprintf(err, err_cap, "out of memory"); return NULL; }
    srv->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (srv->listen_fd == SOCK_INVALID) {
        if (err && err_cap) snprintf(err, err_cap, "socket() failed");
        free(srv);
        return NULL;
    }
    setsockopt(srv->listen_fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof opt);
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(0x7F000001u); /* 127.0.0.1 strictly */
    addr.sin_port = htons((uint16_t)(port > 0 ? port : 0));
    if (bind(srv->listen_fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
        if (err && err_cap) snprintf(err, err_cap, "bind 127.0.0.1:%d failed", port);
        sock_close(srv->listen_fd);
        free(srv);
        return NULL;
    }
    if (listen(srv->listen_fd, 16) != 0) {
        if (err && err_cap) snprintf(err, err_cap, "listen() failed");
        sock_close(srv->listen_fd);
        free(srv);
        return NULL;
    }
    if (getsockname(srv->listen_fd, (struct sockaddr *)&addr, &alen) == 0)
        srv->port = (int)ntohs(addr.sin_port);
    else
        srv->port = port;
    sock_set_nonblock(srv->listen_fd);
    {
        int i;
        for (i = 0; i < NET_MAX_CLIENTS; i++) srv->clients[i].fd = SOCK_INVALID;
    }
    return srv;
}

void mcp_http_stop(McpHttpServer *srv) {
    int i;
    if (!srv) return;
    for (i = 0; i < NET_MAX_CLIENTS; i++) client_reset(&srv->clients[i]);
    if (srv->listen_fd != SOCK_INVALID) sock_close(srv->listen_fd);
    free(srv);
}

int mcp_http_port(const McpHttpServer *srv) { return srv ? srv->port : 0; }
uint64_t mcp_http_requests(const McpHttpServer *srv) { return srv ? srv->req_count : 0; }
int mcp_http_sse_clients(const McpHttpServer *srv) {
    int i, n = 0;
    if (!srv) return 0;
    for (i = 0; i < NET_MAX_CLIENTS; i++)
        if (srv->clients[i].active && srv->clients[i].is_sse) n++;
    return n;
}

void mcp_http_poll(McpHttpServer *srv, ScalpelState *sc, int timeout_ms) {
    fd_set rfds;
    int maxfd, i;
    struct timeval tv;
    double now;
    if (!srv || !sc || srv->listen_fd == SOCK_INVALID) return;
    now = time_seconds();

    FD_ZERO(&rfds);
    FD_SET(srv->listen_fd, &rfds);
    maxfd = (int)srv->listen_fd;
    for (i = 0; i < NET_MAX_CLIENTS; i++) {
        if (!srv->clients[i].active) continue;
        if (!srv->clients[i].is_sse && now - srv->clients[i].last_active > 15.0) {
            client_reset(&srv->clients[i]);
            continue;
        }
        FD_SET(srv->clients[i].fd, &rfds);
        if ((int)srv->clients[i].fd > maxfd) maxfd = (int)srv->clients[i].fd;
    }

    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    if (select(maxfd + 1, &rfds, NULL, NULL, &tv) <= 0) return;

    /* Accept new connections */
    if (FD_ISSET(srv->listen_fd, &rfds)) {
        for (;;) {
            SockFd cfd = accept(srv->listen_fd, NULL, NULL);
            int slot = -1;
            if (cfd == SOCK_INVALID) break;
            for (i = 0; i < NET_MAX_CLIENTS; i++) if (!srv->clients[i].active) { slot = i; break; }
            if (slot < 0) { sock_close(cfd); break; }
            sock_set_nonblock(cfd);
            srv->clients[slot].fd = cfd;
            srv->clients[slot].active = true;
            srv->clients[slot].is_sse = false;
            srv->clients[slot].last_active = now;
        }
    }

    /* Read from ready clients */
    for (i = 0; i < NET_MAX_CLIENTS; i++) {
        NetClient *c = &srv->clients[i];
        char tmp[4096];
        if (!c->active || !FD_ISSET(c->fd, &rfds)) continue;
#if defined(_WIN32)
        int n = recv(c->fd, tmp, (int)sizeof tmp, 0);
#else
        ssize_t n = recv(c->fd, tmp, sizeof tmp, 0);
#endif
        if (n <= 0) {
            if (n < 0 && sock_would_block()) continue;
            client_reset(c);
            continue;
        }
        c->last_active = now;
        if (c->is_sse) continue; /* SSE clients don't send bodies */
        if (c->rlen + (size_t)n > NET_MAX_REQ) { client_reset(c); continue; }
        if (c->rlen + (size_t)n + 1 > c->rcap) {
            size_t nc = c->rcap ? c->rcap * 2 : 4096;
            char *nb;
            while (nc < c->rlen + (size_t)n + 1) nc *= 2;
            nb = (char *)realloc(c->rbuf, nc);
            if (!nb) { client_reset(c); continue; }
            c->rbuf = nb; c->rcap = nc;
        }
        memcpy(c->rbuf + c->rlen, tmp, (size_t)n);
        c->rlen += (size_t)n;
        c->rbuf[c->rlen] = '\0';

        /* Check if complete HTTP headers + body have arrived */
        {
            char *hend = strstr(c->rbuf, "\r\n\r\n");
            size_t hlen, clen = 0;
            char clbuf[32];
            if (!hend) continue;
            hlen = (size_t)(hend - c->rbuf);
            if (find_header_val(c->rbuf, hlen, "Content-Length", clbuf, sizeof clbuf))
                clen = (size_t)strtoull(clbuf, NULL, 10);
            if (clen > NET_MAX_REQ) { client_reset(c); continue; }
            if (c->rlen < hlen + 4 + clen) continue;
            if (handle_http_request(srv, c, sc, c->rbuf, hlen, c->rbuf + hlen + 4, clen))
                client_reset(c);
            else {
                free(c->rbuf); c->rbuf = NULL; c->rlen = c->rcap = 0;
            }
        }
    }
}

int mcp_serve_http(ScalpelState *sc, int port) {
    char err[160];
    McpHttpServer *srv;
    if (!sc) return 1;
    if (port < 0) port = 7777;
    srv = mcp_http_start(port, err, sizeof err);
    if (!srv) {
        fprintf(stderr, "scalpel --mcp-http: %s\n", err);
        return 1;
    }
    g_http_stop = 0;
    signal(SIGINT, on_sig);
#if !defined(_WIN32)
    signal(SIGTERM, on_sig);
    signal(SIGPIPE, SIG_IGN);
#endif
    fprintf(stderr, "Scalpel MCP + Chronicle Hub listening on http://127.0.0.1:%d\n"
                    "  Streamable HTTP MCP : POST http://127.0.0.1:%d/mcp\n"
                    "  Legacy SSE MCP      : GET  http://127.0.0.1:%d/sse\n"
                    "  Chronicle Sync      : GET  http://127.0.0.1:%d/chronicle/bundle\n"
                    "                        POST http://127.0.0.1:%d/chronicle/sync\n"
                    "  Status              : GET  http://127.0.0.1:%d/status\n",
            srv->port, srv->port, srv->port, srv->port, srv->port, srv->port);
    fflush(stderr);
    while (!g_http_stop) {
        mcp_http_poll(srv, sc, 50);
    }
    mcp_http_stop(srv);
    return 0;
}
