# scalpel - advanced reverse engineering GUI (proprietary first-party C99).
# Built on the app_shell template: SDL3 shim only, everything else 1P.
# Cross-platform: macOS / Linux / Windows (MinGW or MSVC via manual flags)
# Strict C99. No third-party UI/font/image libraries.

CC      ?= cc
CFLAGS  ?= -std=c99 -Wall -Wextra -Wpedantic -O2 -Iinclude
# Auto header deps: without these, editing a header (e.g. App layout)
# silently links stale objects that read fields at wrong offsets.
CFLAGS  += -MMD -MP
LDFLAGS ?=
LDLIBS  ?= -lm

UNAME_S := $(shell uname -s 2>/dev/null)
ifeq ($(UNAME_S),Darwin)
  SDL_CFLAGS := $(shell pkg-config --cflags sdl3 2>/dev/null)
  SDL_LIBS   := $(shell pkg-config --libs sdl3 2>/dev/null)
  PLAT_SRC   := src/platform_cocoa.m
  PLAT_LIBS  := -framework AppKit
else ifeq ($(OS),Windows_NT)
  PLAT_SRC   := src/platform_win.c
  PLAT_LIBS  := -ldwmapi -lws2_32
  # pkg-config first (MSYS2 etc.); SDL3_DIR SDK layout as fallback
  SDL_CFLAGS := $(shell pkg-config --cflags sdl3 2>/dev/null)
  SDL_LIBS   := $(shell pkg-config --libs sdl3 2>/dev/null)
  ifeq ($(SDL_LIBS),)
    SDL_CFLAGS := -I$(SDL3_DIR)/include
    SDL_LIBS   := -L$(SDL3_DIR)/lib -lSDL3
  endif
else
  SDL_CFLAGS := $(shell pkg-config --cflags sdl3 2>/dev/null)
  SDL_LIBS   := $(shell pkg-config --libs sdl3 2>/dev/null)
  PLAT_SRC   := src/platform_stub.c
endif

CFLAGS += $(SDL_CFLAGS)
LDLIBS += $(SDL_LIBS) $(PLAT_LIBS)

ENGINE_SRC := src/app_core.c src/scalpel_binary.c src/scalpel_disasm.c src/scalpel_analysis.c \
              src/scalpel_state.c src/scalpel_deobf.c src/scalpel_intel.c src/scalpel_collab.c \
              src/scalpel_chronicle.c src/scalpel_json.c src/scalpel_mcp.c src/scalpel_net.c \
              src/scalpel_emu.c src/scalpel_swarm.c
SRC := src/main.c $(ENGINE_SRC) src/core.c src/fnt1.c src/font.c src/coverage.c src/checksum.c \
       src/app_ui.c src/app_app.c src/scalpel_ui.c src/scalpel_graph.c src/scalpel_deobf_ui.c \
       src/scalpel_intel_ui.c src/scalpel_agents_ui.c $(PLAT_SRC)
OBJ := $(SRC:.c=.o)
OBJ := $(OBJ:.m=.o)
BIN := scalpel

.PHONY: all clean run check test test-ui sanitize shaders font app
all: $(BIN)

# macOS .app bundle (binary + Info.plist; SDL3 stays a system dylib)
app: $(BIN)
	rm -rf "Scalpel.app"
	mkdir -p "Scalpel.app/Contents/MacOS" "Scalpel.app/Contents/Resources"
	cp $(BIN) "Scalpel.app/Contents/MacOS/scalpel"
	cp tools/Info.plist.in "Scalpel.app/Contents/Info.plist"
	cp tools/AppIcon.icns "Scalpel.app/Contents/Resources/AppIcon.icns"
	@echo "built Scalpel.app (open with: open 'Scalpel.app')"

# regenerate SPIR-V header (needs glslangValidator; header is committed)
shaders:
	python3 tools/gen_shaders.py

# regenerate the compiled-in font blob from fonts/*.ttf (header is committed)
font:
	python3 tools/ttf_to_fnt1.py fonts/JetBrainsMono-Regular.ttf include/app_font_blob.h

test:
	$(CC) -std=c99 -Wall -Wextra -Wpedantic -Iinclude -o tests/test_core_bin tests/test_core.c src/app_core.c src/core.c src/fnt1.c src/font.c src/coverage.c src/checksum.c -lm && ./tests/test_core_bin; rc1=$$?; rm -f tests/test_core_bin; \
	$(CC) -std=c99 -Wall -Wextra -Wpedantic -Iinclude -o tests/test_scalpel_bin tests/test_scalpel.c $(ENGINE_SRC) -lm && ./tests/test_scalpel_bin; rc2=$$?; rm -f tests/test_scalpel_bin; \
	if [ $$rc1 -ne 0 ] || [ $$rc2 -ne 0 ]; then exit 1; fi

# Exercise the real event loop and widgets using SDL events only (no window).
# Keep the engine suites usable on machines without the SDL SDK.
UI_TEST_OBJ := $(filter-out src/main.o,$(OBJ))
test-ui: $(UI_TEST_OBJ)
	@set -e; dir=$$(mktemp -d tests/.workspace.XXXXXX); trap 'rm -rf "$$dir"' EXIT; \
	mkdir "$$dir/tests"; \
	$(CC) $(filter-out -MMD -MP,$(CFLAGS)) -o "$$dir/test_workspace_bin" tests/test_workspace.c $(UI_TEST_OBJ) $(LDFLAGS) $(LDLIBS); \
	(cd "$$dir" && SCALPEL_OPEN= SCALPEL_RECENTS_FILE=tests/.tmp_ui_recents.txt ./test_workspace_bin)

$(BIN): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $(OBJ) $(LDFLAGS) $(LDLIBS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

src/platform_cocoa.o: src/platform_cocoa.m
	$(CC) -Wall -Wextra -O2 -Iinclude $(SDL_CFLAGS) -MMD -MP -c $< -o $@

run: $(BIN)
	./$(BIN)

# Both suites under ASan+UBSan (the parser/disasm fuzz surface).
# Kept separate from `test` so the default gate stays fast and portable.
SAN_FLAGS = -std=c99 -Wall -Wextra -Iinclude -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all
# Keep absolute workspace paths out of the debug symbols left by Clang.
SAN_FLAGS += $(if $(findstring clang,$(shell $(CC) --version 2>/dev/null)),-fdebug-compilation-dir=.)
sanitize:
	$(CC) $(SAN_FLAGS) -o tests/test_core_bin tests/test_core.c src/app_core.c src/core.c src/fnt1.c src/font.c src/coverage.c src/checksum.c -lm && ./tests/test_core_bin; rc1=$$?; rm -f tests/test_core_bin; \
	$(CC) $(SAN_FLAGS) -o tests/test_scalpel_bin tests/test_scalpel.c $(ENGINE_SRC) -lm && ./tests/test_scalpel_bin; rc2=$$?; rm -f tests/test_scalpel_bin; \
	if [ $$rc1 -ne 0 ] || [ $$rc2 -ne 0 ]; then exit 1; fi

# Compile-only strictness gate (no window needed; .m checked separately by build)
check:
	$(CC) -std=c99 -Wall -Wextra -Wpedantic -Werror -Iinclude $(SDL_CFLAGS) -fsyntax-only $(filter %.c,$(SRC)) && echo "C99 strict: OK"

clean:
	rm -f $(OBJ) $(BIN) $(OBJ:.o=.d)

-include $(OBJ:.o=.d)
