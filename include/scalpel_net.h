/* scalpel_net.h - Non-blocking multi-client MCP HTTP (Streamable-HTTP + SSE)
   and Chronicle Federation server. Loopback-bound (127.0.0.1) by default.
   Runs both headless (`scalpel --mcp-http`) and embedded in the GUI frame
   loop with zero threads/mutexes. Pure first-party C99 (POSIX / Winsock2). */
#ifndef SCALPEL_NET_H
#define SCALPEL_NET_H

#include "scalpel_state.h"

typedef struct McpHttpServer McpHttpServer;

/* Bind & listen on 127.0.0.1:<port> (port=0 picks an ephemeral OS port).
   Returns NULL on failure and populates err. */
McpHttpServer *mcp_http_start(int port, char *err, size_t err_cap);

/* Non-blocking poll of listening socket + active clients.
   Pass timeout_ms=0 in GUI frame loops, or 25..100 in headless server loops. */
void mcp_http_poll(McpHttpServer *srv, ScalpelState *sc, int timeout_ms);

void     mcp_http_stop(McpHttpServer *srv);
int      mcp_http_port(const McpHttpServer *srv);
int      mcp_http_sse_clients(const McpHttpServer *srv);
uint64_t mcp_http_requests(const McpHttpServer *srv);

/* Blocking headless server loop (runs until SIGINT/SIGTERM or fatal error). */
int mcp_serve_http(ScalpelState *sc, int port);

#endif
