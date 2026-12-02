# Lumo instructions — scalpel

Read `.lumo/memory.md` first; its lessons are binding, not background.

## Hard stops
1. Identical tool call already made this session → do not make it again.
2. Search/edit returned "No matches" / "not found" → accept the result. Change approach or report the gap; never rephrase-and-retry the same call.
3. Two failed attempts at the same subgoal → stop, summarise what you tried and what blocked you, and end the turn.

## Scope
- Do exactly the named task. A vague prompt ("improve capabilities", "fix all issues") is not licence to roam: choose one specific, verifiable improvement, name it in your first reply line, finish it, verify with `make check` + `make test`, then stop.
- Outline before reading: `fs_search mode=outline` for files over ~400 lines, then read single ranges. Batch independent reads in one response.

## fs_search quick reference
- `query`: regex over file lines. `root`: directory only. `glob`: file filter.
- RIP-relative in the disassembler: search `has_rip|rip_disp|\[rip` in `src/scalpel_disasm.c`.

## Repo facts
- Strict C99, first-party only, monochrome theme (`include/app_theme.h`, `STYLE.md`). Build gates: `make check`, `make test`.
- Disassemblers: `src/scalpel_disasm.c` (x86-64 + ARM64). Deobf: `src/scalpel_deobf.c`. UI: `src/scalpel_ui.c`, `src/app_ui.c`, `src/app_app.c`.
