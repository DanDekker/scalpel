# Scalpel — Reverse Engineering Workbench, Full MCP & Chronicle Spacetime VCS

First-party **C99** reverse-engineering workbench built on the
`app_shell` template shell (splash, glass menus, page shell):
monochrome with semantic accents, cross-platform (macOS / Windows / Linux),
SDL3 + SDL_GPU only. Every widget, the layout engine, the embedded font,
theming, logging, the RE & decompiler engine, the JSON/MCP server, the
HTTP/SSE transport, and **Chronicle** are 100% first-party C99 code — no
UI toolkit, no font files, no image assets, no third-party parsers, no Git.

## Build & Run

```sh
make           # builds ./scalpel
make run       # builds and launches the GUI
make test      # core + scalpel + JSON/Intel/Chronicle/MCP suites
make test-ui   # windowless SDL GUI event & page tests
make sanitize  # full ASan + UBSan gate
make check     # strict C99 syntax gate (-Werror -pedantic)
make app       # macOS bundle: Scalpel.app  (open with: open 'Scalpel.app')
make clean
```

### CLI & Headless Modes

```sh
./scalpel [file] [--session S] [--listen [PORT]]  # GUI (+ optional live MCP/Chronicle hub)
./scalpel --mcp [file] [--session S]              # stdio MCP JSON-RPC 2.0 server
./scalpel --mcp-http [PORT] [file] [--session S]  # multi-agent Streamable HTTP + SSE MCP + Chronicle hub
./scalpel --dump [file]                           # headless binary analysis dump
./scalpel --triage [file]                         # automated security posture & priority target ranking
./scalpel --swarm [file] [--session S] [--json] [--report-out P] [--chronicle-out P]
                                                  # headless 8-phase autonomous RE & threat-chain swarm
./scalpel --decompile <func|va> [file]            # structured C-like pseudocode + function profile
./scalpel --report [file] [--session S]           # export unified Markdown RE & Chronicle report
./scalpel --write-demo PATH                       # write synthetic demo ELF64 to PATH
```

## Full MCP & Multi-Agent Collaboration

Scalpel implements the **Model Context Protocol (MCP `2025-03-26` / `2024-11-05`)**
natively in first-party C99 over three complementary transports:

- **Stdio (`--mcp`)**: Auto-detects both newline-delimited JSON-RPC and
  `Content-Length` framing. Drop directly into Claude Desktop, Cursor, or
  any MCP client.
- **Streamable HTTP & Legacy SSE (`--mcp-http [port]` or live inside the GUI
  via `--listen [port]` / Agents page → *Start MCP Hub*)**: Loopback-bound
  (`127.0.0.1`) non-blocking server handling concurrent agents simultaneously:
  - `POST /mcp` (Streamable HTTP with `Mcp-Session-Id`)
  - `GET /sse` + `POST /message?sessionId=...` (HTTP+SSE compatibility)
  - `GET /status` & `GET /health`
  - `GET /chronicle/bundle` & `POST /chronicle/sync` (Chronicle peer sync)
- **Shared Cross-Process Session (`--session <file>`)**: Atomic file-backed
  blackboard & Chronicle store so multiple separate `--mcp` stdio agents AND
  a live GUI instance collaborate seamlessly.

### Multi-Agent Primitives (64 MCP Tools + Resources + Prompts)

- **RE & Intelligence**: `binary_info`, `open_binary`, `triage_report`,
  `list_sections`, `list_symbols`, `list_functions`, `list_strings`,
  `disassemble`, `read_bytes`, `search_bytes` (text, hex, and masked hex
  wildcards like `48 8b ?? 00 ?? e8`), `get_xrefs` (full directed incoming
  and outgoing edges), `get_cfg`, `get_call_graph`, `decompile_function`
  (x86-64 + ARM64 structured C-like pseudocode + complexity/loops/risk),
  `run_deobfuscation`, `get_deobf_findings`, `resolve_api_hash`,
  `patch_bytes`, `patch_manage`, `rename_symbol`, `set_comment`,
  `set_prototype`, `manage_bookmarks`, `get_annotations`.
- **Swarm Coordination**: `agent_register`, `agent_list`, `agent_heartbeat`,
  `task_create`, `task_auto_plan`, `task_list`, `task_claim`, `task_update`,
  `claim_lock` (lease-based VA range locks preventing duplicate work &
  conflicting binary patches), `finding_add`, `finding_review` (peer
  verification / dispute / rejection), `finding_list`, `message_send`,
  `message_read` (broadcast `*`, direct `agent_id`, or `@role` handoffs),
  `export_report`, `gui_control` (inspect & visually drive the running GUI!).
- **Deep Autonomy & Dynamic Workflows**: `swarm_run` (8-phase autonomous RE
  swarm: Scout, Hunter, Deobf, Correlator, Reverser, Emulator, Synthesizer,
  Auditor), `emu_run_function` (sandboxed x86-64/ARM64 micro-emulator with
  `seed_text` inputs, XMM/SIMD, pre/post-index writeback & syscall names),
  `emu_unpack_diff` (exact image unpack byte diffs + optional Chronicle branch
  patch), `find_call_paths` (BFS entry-to-target reachability),
  `analyze_secrets_and_iocs` (keys/tokens/Base64/deobf IOCs + xref-linked
  functions), `decode_data` (Base64/XOR/ADD decoder + IOC classifier),
  `find_vuln_sinks` (full-binary sink + auth-gate scan),
  `get_workflow_report` (synthesized attack chains & executive next steps),
  `inspect_function_deep` (1-call complete function dossier + optional emu),
  `find_magic_constants` (crypto/hash/VM/protocol constants in code & data),
  `diff_binary_regions` (byte diff + entropy + constant XOR hint),
  `trace_data_xrefs_recursive` (N-hop data-ref -> caller taint graph),
  `batch_annotate` (atomic multi-annotation + Chronicle commit), and
  `auto_analyze_overlay` (trailing overlay detection, entropy & magics).
- **MCP Resources & Prompts**: `scalpel://binary/info`,
  `scalpel://binary/triage`, `scalpel://collab/state`,
  `scalpel://collab/report`, `scalpel://chronicle/status`,
  `scalpel://chronicle/bundle`, `scalpel://function/{va}/pseudocode`, plus
  built-in prompts (`triage-binary`, `analyze-function`, `deobfuscate-binary`,
  `multi-agent-coordinate`, `multi-agent-worker`, `hunt-secrets-and-crypto`,
  `trace-attack-surface`, `dynamic-unpack-and-diff`, `audit-vulnerabilities`,
  `reverse-crypto-routine`, `inspect-overlay-and-payloads`).

## Chronicle — Proprietary Spacetime Version Control

**Chronicle** (`scalpel_chronicle.h/.c`) is Scalpel's own proprietary,
content-addressed version control engine designed specifically for
multi-agent reverse engineering across **time** and **space** (not Git):

- **FIPS 180-4 SHA-256 Content Addressing**: Every binary image, canonical
  workspace snapshot, and commit node is cryptographically hashed.
- **Causal DAG + Lamport Clocks**: Every commit captures binary patch deltas,
  renames, comments, prototypes, bookmarks, findings, and tasks with author
  provenance, role, parent links (including 2-parent merge commits), and a
  distributed Lamport logical clock.
- **Timelines (Branches) & Time-Travel Checkout**: Agents can fork isolated
  speculative timelines (`chronicle_branch`, `chronicle_checkout`) to test
  deobfuscation or bypass patches without disturbing `main`, and time-travel
  back to any historical commit or milestone tag (`chronicle_tag`) with
  instant atomic byte + annotation restoration.
- **True 3-Way Semantic Diff & Merge**: Finds the Lowest Common Ancestor
  (LCA) in the DAG and merges at the RE entity level — non-overlapping byte
  patches, renames, comments, and findings from multiple agents merge
  cleanly (with automatic ID reconciliation for independent findings!),
  while true conflicts at the same byte offset or VA are reported explicitly
  and resolved via `strict`, `ours`, or `theirs` strategies.
- **Collaboration Across Space (Chronicle Bundles & HTTP Federation)**:
  Export/import portable `.chron` bundles (`chronicle_export_bundle`,
  `chronicle_import_bundle`) or sync over HTTP (`POST /chronicle/sync`).
  Binary SHA-256 verification prevents applying history to the wrong image,
  duplicate commits deduplicate idempotently, and diverged remote timelines
  are preserved safely under `peer/<name>/<branch>`.

## Pages & Keys

| Key | Page | What |
|---|---|---|
| `0` | Home | Binary summary, recent files |
| `1` | Workspace | Disassembly (inline comments/renames/strings/agent presence), hex editor, 6-tab sidebar (Sections / Functions / Strings / Bookmarks / Xrefs / Symbols), entropy strip, console |
| `2` | Graph | Control-flow graph with complexity/loop/risk metrics & Pseudocode jump |
| `3` | Deobf | Stack strings, XOR stubs/runs, CF flattening, API hashes, Publish Finding |
| `4` | Intel | Structured C pseudocode decompiler, function profile, prototype editor, binary security triage, N-hop call graph |
| `5` | Agents | Live MCP Hub control, Agent roster, region locks, Task Board, Findings peer-review queue, Agent chat bus, and **Chronicle VCS** timeline explorer |
| `6` | Help | Shortcuts and CLI/MCP reference |
| `7` | Palette | Theme swatches |
| `8` | Settings | Live UI tuning + MCP HTTP Hub settings |

Global 1-click page tabs sit right in the menu bar across every screen.
Workspace shortcuts: `N` inline rename, `;` inline comment, `X` cursor xrefs,
`P` patch mode, `B` bookmark, `Ctrl+F` / `F3` / `Shift+F3` text/hex/masked-hex
search, `Ctrl+G` go-to, `Ctrl+Z` undo, `Ctrl+S` save patches.

### Saving and switching files

The asterisk and unsaved byte count compare the workspace with the last
successful save or open. Hex highlights compare it with the bytes originally
opened. **File → Revert Patches** restores those original bytes in memory and
clears Undo after confirmation. If you saved earlier, reverting can leave
unsaved changes.

When you open another file, load the demo, or quit with unsaved edits, choose
**Save**, **Discard**, or **Cancel**. Use Tab or the arrow keys to move,
Enter to confirm, and Esc to cancel. A failed open keeps the current bytes
and Undo history even if you chose Discard.

`Ctrl+S` or `Cmd+S` saves the active file. Typing a different path in Open
leaves the save destination unchanged. If the file changed on disk or a save
fails, **Save copy** lets you keep your edits in a new file. The demo also
asks for a new file. Neither action replaces an existing destination.
In either path field, `Ctrl+V` or `Cmd+V` replaces the field with a single
path of up to 511 bytes.

## Layout of the code

| Module | Role |
|---|---|
| [scalpel_binary.h](include/scalpel_binary.h) | ELF32/64, PE32/PE32+, Mach-O 32/64 & fat parser |
| [scalpel_disasm.h](include/scalpel_disasm.h) | First-party x86-64 + ARM64/SVE/SME disassemblers |
| [scalpel_analysis.h](include/scalpel_analysis.h) | Strings, entropy, functions, directed xrefs, CFG, KMP & masked hex search |
| [scalpel_deobf.h](include/scalpel_deobf.h) | Stack strings, XOR, CF flattening, API hashes, junk/opaque/anti-debug |
| [scalpel_intel.h](include/scalpel_intel.h) | Function profiling, binary triage, call graphs, x86-64/ARM64 pseudocode lifter |
| [scalpel_json.h](include/scalpel_json.h) | First-party RFC 8259 JSON parser & builder |
| [scalpel_chronicle.h](include/scalpel_chronicle.h) | Chronicle proprietary SHA-256 spacetime VCS, 3-way merge & bundles |
| [scalpel_collab.h](include/scalpel_collab.h) | Multi-agent blackboard, locks, tasks, findings, messaging, session sync, reports |
| [scalpel_mcp.h](include/scalpel_mcp.h) | Full MCP JSON-RPC 2.0 server (50 tools, resources, prompts, stdio) |
| [scalpel_net.h](include/scalpel_net.h) | Non-blocking Streamable HTTP / SSE MCP & Chronicle Federation server |
| [scalpel_ui.c](src/scalpel_ui.c), [scalpel_graph.c](src/scalpel_graph.c), [scalpel_deobf_ui.c](src/scalpel_deobf_ui.c), [scalpel_intel_ui.c](src/scalpel_intel_ui.c), [scalpel_agents_ui.c](src/scalpel_agents_ui.c) | Full SDL_GPU GUI pages |

## Rules of the house

- Strict C99: `-std=c99 -Wall -Wextra -Wpedantic -Werror`, no third-party
  parsers/UI/font/VCS libraries.
- Monochrome + semantic accent theme ([app_theme.h](include/app_theme.h), [STYLE.md](STYLE.md)).
- One platform shim: SDL3 (plus OS socket header). Everything else is 1P C99.
