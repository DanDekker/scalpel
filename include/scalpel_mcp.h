/* scalpel_mcp.h - Full Model Context Protocol (MCP 2025-03-26 / 2024-11-05)
   JSON-RPC 2.0 server for Scalpel: RE tools, deobfuscation, pseudocode,
   binary triage, patching, multi-agent coordination, Chronicle spacetime VCS,
   live GUI control, resources, and agentic workflow prompts.
   First-party C99, headless (no SDL). */
#ifndef SCALPEL_MCP_H
#define SCALPEL_MCP_H

#include "scalpel_state.h"
#include "scalpel_json.h"

/* Process one JSON-RPC 2.0 request string (`req_json`, length `req_len`)
   against `sc`. Writes the JSON-RPC response into `out_resp` (which the
   caller must jb_init() before and jb_free() after).
   Returns true when a response should be sent; returns false for JSON-RPC
   notifications (which require no response per spec). */
bool mcp_handle_json(ScalpelState *sc, const char *req_json, size_t req_len,
                     JsonBuf *out_resp);

/* Run the MCP server over stdin/stdout (blocking until EOF).
   Auto-detects both newline-delimited JSON-RPC (MCP stdio spec) and
   Content-Length: N\r\n\r\n LSP-style framing. Returns 0 on clean EOF. */
int mcp_serve_stdio(ScalpelState *sc);

#endif
