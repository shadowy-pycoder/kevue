PROJNAME := kevue
PROJDIR := $(realpath $(CURDIR))
VERSION := $(shell git describe --tags --dirty --always)
BUILD := $(PROJDIR)/build
BIN := $(PROJDIR)/bin
DOCS := $(PROJDIR)/docs
EXAMPLES := $(PROJDIR)/examples
TESTS := $(PROJDIR)/tests
TARGETS := server
BINARIES := $(addprefix $(BIN)/$(PROJNAME)-,$(TARGETS))
SRC := $(PROJDIR)/src
INCLUDE := $(PROJDIR)/include
LIB := $(PROJDIR)/lib
CC := clang
CFLAGS := -Wall -Wextra -Wshadow -Wconversion -Wpointer-arith -Wno-unused-function -Wno-gnu-zero-variadic-macro-arguments -pedantic -std=c2x -march=native
CFLAGS += -Wno-gnu-statement-expression-from-macro-expansion -Wno-zero-length-array -Wswitch-enum
TCP_SERVER_WORKERS ?= $(shell command -v nproc >/dev/null 2>&1 && nproc || echo 1)
CPPFLAGS := -I$(INCLUDE) -I$(LIB) -D_GNU_SOURCE -DVERSION=\"$(VERSION)\"
LDFLAGS =
LDLIBS  =
MAFLAGS =
MALIBS =
GUI_LDFLAGS = -L$(RAYLIB_PATH)/lib/ -Wl,-Bdynamic
GUI_LDLIBS  = -lraylib -lm
USE_MALLOC ?= 0
USE_JEMALLOC ?= auto
USE_TCMALLOC ?= auto
USE_MIMALLOC ?= auto
USE_ARENA ?= auto
DEBUG ?= 1
ASAN ?= 0
TRACE ?= 0
BENCHMARK ?= 0
HISTORY_PATH ?= $(HOME)/.kevue_history
SINGLE_THREADED_TCP_SERVER ?= 0
SINGLE_THREADED_UNIX_SERVER ?= 0
PREFIX  ?= /usr/local
BINPATH := $(PREFIX)/bin
LIBPATH := $(PREFIX)/lib
INCPATH := $(PREFIX)/include
RAYLIB_PATH := $(LIB)/raylib/raylib-5.5_linux_amd64
RAYLIB_VERSION := 5.5.0
RAYLIB_SONAME := 550

ifeq ($(DEBUG),1)
  CFLAGS += -g3 -O0 -fno-omit-frame-pointer
  CPPFLAGS += -DDEBUG -D__HASHMAP_DETERMINISTIC -DKEVUE_VALGRIND
  LDLIBS += -fno-omit-frame-pointer
  GUI_LDFLAGS += -Wl,-rpath,$(RAYLIB_PATH)/lib/
  ifeq ($(TRACE),1)
    CPPFLAGS += -DTRACE
  endif
else
  CFLAGS += -O3 -flto
  CPPFLAGS += -DNDEBUG
  ifeq ($(BENCHMARK),0)
    CPPFLAGS += -DHASHMAP_MAX_ITEMS_PER_QUERY=1000U
  endif
  LDFLAGS += -flto
endif

ifeq ($(ASAN),1)
  CFLAGS += -fsanitize=address,undefined,alignment -fsanitize=bounds
  LDFLAGS += -fsanitize=address,undefined,alignment -fsanitize=bounds
endif

ifeq ($(USE_MALLOC),1)
  USE_ARENA := 0
  USE_TCMALLOC := 0
  USE_JEMALLOC := 0
  USE_MIMALLOC := 0
endif

ifeq ($(USE_ARENA),auto)
    USE_ARENA := 1
endif

ifeq ($(USE_ARENA),1)
  USE_TCMALLOC := 0
  USE_JEMALLOC := 0
  USE_MIMALLOC := 0
  MAFLAGS = -DUSE_ARENA
endif


ifeq ($(USE_TCMALLOC),auto)
  ifeq ($(shell pkg-config --exists libtcmalloc && echo yes),yes)
    USE_TCMALLOC := 1
  else
    USE_TCMALLOC := 0
  endif
endif

ifeq ($(USE_TCMALLOC),1)
  USE_ARENA := 0
  USE_JEMALLOC := 0
  USE_MIMALLOC := 0
  MAFLAGS = -DUSE_TCMALLOC
  ifeq ($(DEBUG), 1)
    MALIBS = -ltcmalloc_debug
  else
    MALIBS = -ltcmalloc
  endif
endif

ifeq ($(USE_JEMALLOC),auto)
  ifeq ($(shell pkg-config --exists jemalloc && echo yes),yes)
    USE_JEMALLOC := 1
  else
    USE_JEMALLOC := 0
  endif
endif

ifeq ($(USE_JEMALLOC),1)
  USE_ARENA := 0
  USE_TCMALLOC := 0
  USE_MIMALLOC := 0
  MAFLAGS = -DUSE_JEMALLOC
  MALIBS = -ljemalloc
endif

ifeq ($(USE_MIMALLOC),auto)
  ifeq ($(shell pkg-config --exists mimalloc && echo yes),yes)
    USE_MIMALLOC := 1
  else
    USE_MIMALLOC := 0
  endif
endif

ifeq ($(USE_MIMALLOC),1)
  USE_ARENA := 0
  USE_TCMALLOC := 0
  USE_JEMALLOC := 0
  MAFLAGS = -DUSE_MIMALLOC
  MALIBS = -lmimalloc
endif

ifneq ($(SINGLE_THREADED_UNIX_SERVER),0)
  CPPFLAGS  += -DSINGLE_THREADED_UNIX_SERVER -D__HASHMAP_SINGLE_THREADED
else
  ifneq ($(SINGLE_THREADED_TCP_SERVER),0)
    CPPFLAGS  += -DSINGLE_THREADED_TCP_SERVER -D__HASHMAP_SINGLE_THREADED
  else
    CPPFLAGS  += -DKEVUE_TCP_SERVER_WORKERS=$(TCP_SERVER_WORKERS)
  endif
endif

.PHONY: default all clean run debug release compile_commands docs examples tests install uninstall

default: $(BINARIES)
all: default

OBJECTS = $(patsubst $(SRC)/%.c, $(BUILD)/%.o, $(wildcard $(SRC)/*.c))
OBJECTS += $(patsubst $(LIB)/%.c, $(BUILD)/%.o, $(wildcard $(LIB)/*.c))
OBJECTS := $(filter-out $(BUILD)/clay_renderer_raylib.o,$(OBJECTS))
COMMON_OBJECTS := $(filter-out $(foreach t,$(TARGETS),$(BUILD)/$(t).o),$(OBJECTS))
EXAMPLES_OBJECTS = $(patsubst $(EXAMPLES)/%.c, $(BUILD)/%.o, $(wildcard $(EXAMPLES)/*.c))
HEADERS = $(wildcard $(INCLUDE)/*.h)
HEADERS += $(wildcard $(LIB)/*.h)
EXAMPLE_BINARIES:= $(patsubst $(BUILD)/%.o,$(BIN)/$(PROJNAME)-%,$(EXAMPLES_OBJECTS))

$(BUILD):
	mkdir -p $(BUILD)

$(BIN):
	mkdir -p $(BIN)

$(BUILD)/%.o: $(SRC)/%.c  $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) $(CPPFLAGS) $(MAFLAGS) -c $< -o $@

$(BUILD)/%.o: $(LIB)/%.c $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) $(CPPFLAGS) $(MAFLAGS) -w -c $< -o $@

$(BUILD)/gui.o: CFLAGS += -Wno-overlength-strings -Wno-missing-braces -Wno-unused-parameter
$(BUILD)/gui.o: CFLAGS := $(filter-out -Wconversion -Wswitch-enum,$(CFLAGS))
$(BUILD)/%.o: $(EXAMPLES)/%.c | $(BUILD)
	$(CC) $(CFLAGS) $(CPPFLAGS) $(MAFLAGS) -c $< -o $@

.PRECIOUS: $(OBJECTS) $(EXAMPLES_OBJECTS) $(FUZZ_OBJECTS)

$(BIN)/$(PROJNAME)-server: LDLIBS += -pthread

$(BIN)/$(PROJNAME)-cli: CPPFLAGS += -DHISTORY_PATH=\"$(HISTORY_PATH)\"

$(BIN)/$(PROJNAME)-gui: CPPFLAGS += -I$(RAYLIB_PATH)/include/
$(BIN)/$(PROJNAME)-gui: $(COMMON_OBJECTS) $(BUILD)/gui.o | $(BIN)
	$(CC) $^ $(LDFLAGS) $(LDLIBS) $(GUI_LDFLAGS) $(GUI_LDLIBS) $(MALIBS) -o $@

$(BIN)/$(PROJNAME)-%: $(COMMON_OBJECTS) $(BUILD)/%.o | $(BIN)
	$(CC) $^ $(LDFLAGS) $(LDLIBS) $(MALIBS) -o $@

run: $(BIN)/$(PROJNAME)-server
	./$(notdir $(BIN))/$(PROJNAME)-server

examples: $(EXAMPLE_BINARIES)

debug:
	$(MAKE) DEBUG=1 default

release:
	$(MAKE) DEBUG=0 ASAN=0 default examples

$(BIN)/kevue-test-fill-server: | $(BIN)
	$(CC) -g3 -I$(INCLUDE) -I$(LIB) $(TESTS)/test_fill_server.c -o $(BIN)/kevue-test-fill-server -DKEVUE_VALGRIND -DDEBUG $(MAFLAGS) $(MALIBS)

tests: $(BIN)/kevue-test-fill-server  | $(BIN)
	$(CC) -g3 -fsanitize=thread,undefined -I$(INCLUDE) -I$(LIB) $(TESTS)/test_crash_threaded_hashmap.c -o $(BIN)/kevue-test-crash-threaded-hashmap -DDEBUG $(MAFLAGS) $(MALIBS)
	$(CC) -g3 -I$(INCLUDE) -I$(LIB) $(TESTS)/test_request_deserialize.c -o $(BIN)/kevue-test-request-deserialize -DKEVUE_VALGRIND -DDEBUG $(MAFLAGS) $(MALIBS)
	$(CC) -g3 -I$(INCLUDE) -I$(LIB) $(TESTS)/test_string.c -o $(BIN)/kevue-test-string -DKEVUE_VALGRIND -DDEBUG $(MAFLAGS) $(MALIBS)
	$(CC) -g3 -I$(INCLUDE) -I$(LIB) $(TESTS)/test_get_request.c -o $(BIN)/kevue-test-get-request -DKEVUE_VALGRIND -DDEBUG $(MAFLAGS) $(MALIBS)
	$(CC) -g3 -I$(INCLUDE) -I$(LIB) $(TESTS)/test_arena.c -o $(BIN)/kevue-test-arena -DKEVUE_VALGRIND -DDEBUG -DUSE_ARENA


$(BIN)/kevue-bench-server: | $(BIN)
	$(CC) -O3 -flto -march=native -I$(INCLUDE) -I$(LIB) ./benchmarks/bench_server.c -o $(BIN)/kevue-bench-server $(MAFLAGS) $(MALIBS)

.PHONY: bench-server
bench-server: $(BIN)/kevue-bench-server  | $(BIN)
	./$(notdir $(BIN))/kevue-bench-server

$(BIN)/kevue-bench-unix-server: | $(BIN)
	$(CC) -O3 -flto -march=native ./benchmarks/bench_unix_server.c -o $(BIN)/kevue-bench-unix-server $(CPPFLAGS) $(LDLIBS) $(MAFLAGS) $(MALIBS)

.PHONY: bench-unix-server
bench-unix-server: $(BIN)/kevue-bench-unix-server  | $(BIN)
	./$(notdir $(BIN))/kevue-bench-unix-server

$(BIN)/kevue-bench-hashmap: | $(BIN)
	$(CC) -O3 -flto -march=native -I$(INCLUDE) -I$(LIB) ./benchmarks/bench_hashmap.c -o $(BIN)/kevue-bench-hashmap -D__HASHMAP_SINGLE_THREADED $(MAFLAGS) $(MALIBS)

.PHONY: bench-hashmap
bench-hashmap: $(BIN)/kevue-bench-hashmap  | $(BIN)
	./$(notdir $(BIN))/kevue-bench-hashmap

.PHONY: benchmarks
benchmarks: $(BIN)/kevue-bench-server $(BIN)/kevue-bench-unix-server $(BIN)/kevue-bench-hashmap

.PHONY: cpuprof
cpuprof: $(BIN)/kevue-test-fill-server | $(BIN)
	CPUPROFILE=cpu.prof $(BIN)/kevue-test-fill-server
	# pprof --web ./cpu.prof

.PHONY: memprof
memprof: $(BIN)/kevue-test-fill-server | $(BIN)
	HEAPPROFILE=mem.prof $(BIN)/kevue-test-fill-server
	# pprof --web ./bin/kevue-test-fill-server ./mem.prof.0001.heap

.PHONY: leakcheck
leakcheck: $(BIN)/kevue-test-fill-server | $(BIN)
	HEAPCHECK=normal $(BIN)/kevue-test-fill-server
	# pprof --inuse_objects --lines --edgefraction=1e-10 --nodefraction=1e-10 --pdf ./bin/kevue-test-fill-server "/tmp/kevue-test-fill-server.<pid>._main_-end.heap" > leak.pdf


AFL_CC          ?= afl-clang-fast
AFL_CFLAGS      := -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra
AFL_INCLUDES    := -I$(INCLUDE) -I$(LIB)
FUZZ_BUILD      := $(PROJDIR)/fuzz/build
FUZZ_BIN        := $(PROJDIR)/fuzz/bin
FUZZ_OUT_BASE   := $(PROJDIR)/fuzz/out
FUZZ_SEEDS_BASE := $(PROJDIR)/fuzz/seeds
FUZZ_DICT_BASE  := $(PROJDIR)/fuzz/dict
FUZZ_HARNESS 	:= $(wildcard $(PROJDIR)/fuzz/harness/*.c)
FUZZ_NAMES   	:= $(patsubst $(PROJDIR)/fuzz/harness/%.c,%,$(FUZZ_HARNESS))
FUZZ_OBJS_NAMES := protocol.o buffer.o allocator.o
FUZZ_OBJECTS    := $(addprefix $(FUZZ_BUILD)/,$(FUZZ_OBJS_NAMES))

.PHONY: fuzz-dirs
fuzz-dirs: $(FUZZ_BIN)
	mkdir -p $(FUZZ_BUILD)
	@for h in $(FUZZ_NAMES); do \
	    mkdir -p $(FUZZ_OUT_BASE)/$$h; \
	done

$(FUZZ_BUILD)/%.o: $(SRC)/%.c $(HEADERS) | $(FUZZ_BUILD)
	$(AFL_CC) $(AFL_CFLAGS) $(AFL_INCLUDES) -c $< -o $@

$(FUZZ_BUILD)/fuzz_%.o: $(FUZZ_HARNESS) $(HEADERS) | $(FUZZ_BUILD)
	$(AFL_CC) $(AFL_CFLAGS) $(AFL_INCLUDES) -c $< -o $@

$(FUZZ_BIN):
	mkdir -p $(FUZZ_BIN)

$(FUZZ_BIN)/%: $(FUZZ_BUILD)/%.o $(FUZZ_OBJECTS) | $(FUZZ_BIN)
	$(AFL_CC) $(AFL_CFLAGS) $(AFL_INCLUDES) $^ -o $@

.PHONY: fuzz-build
fuzz-build: fuzz-dirs $(FUZZ_BIN)/fuzz_request $(FUZZ_BIN)/fuzz_response

.PHONY: fuzz-request
fuzz-request: $(FUZZ_BIN)/fuzz_request | fuzz-dirs
	ASAN_OPTIONS="abort_on_error=1:halt_on_error=1:symbolize=0:detect_stack_use_after_return=1:max_malloc_fill_size=$$((1<<30))" \
	AFL_SKIP_CPUFREQ=1 AFL_DEBUG=1 AFL_AUTORESUME=1 afl-fuzz \
		-i $(FUZZ_SEEDS_BASE)/request \
		-o $(FUZZ_OUT_BASE)/request \
		-x $(FUZZ_DICT_BASE)/request/protocol.dict -- $(FUZZ_BIN)/fuzz_request

.PHONY: fuzz-response
fuzz-response: $(FUZZ_BIN)/fuzz_response | fuzz-dirs
	ASAN_OPTIONS="abort_on_error=1:halt_on_error=1:symbolize=0:detect_stack_use_after_return=1:max_malloc_fill_size=$$((1<<30))" \
	AFL_SKIP_CPUFREQ=1 AFL_DEBUG=1 AFL_AUTORESUME=1 afl-fuzz \
		-i $(FUZZ_SEEDS_BASE)/response \
		-o $(FUZZ_OUT_BASE)/response \
		-x $(FUZZ_DICT_BASE)/response/protocol.dict -- $(FUZZ_BIN)/fuzz_response

compile_commands:
	bear -- make --always-make all examples fuzz-build tests benchmarks

docs:
	doxygen

clean:
	rm -rf $(BUILD)
	rm -rf $(BIN)
	rm -rf $(DOCS)
	rm -rf $(FUZZ_OUT_BASE)/*
	rm -rf $(FUZZ_BIN)/*
	rm -rf $(FUZZ_BUILD)/*
	rm -f *.prof
	rm -f *.heap

install:
	install -d $${DESTDIR}$(BINPATH)
	install -m 0755 $(BIN)/$(PROJNAME)-server $${DESTDIR}$(BINPATH)/$(PROJNAME)-server
	install -m 0755 $(BIN)/$(PROJNAME)-cli $${DESTDIR}$(BINPATH)/$(PROJNAME)-cli
	install -m 0755 $(BIN)/$(PROJNAME)-gui $${DESTDIR}$(BINPATH)/$(PROJNAME)-gui
	install -m 0755 $(RAYLIB_PATH)/lib/libraylib.so.$(RAYLIB_VERSION) $${DESTDIR}$(LIBPATH)/
	ln -sf libraylib.so.$(RAYLIB_VERSION) $${DESTDIR}$(LIBPATH)/libraylib.so.$(RAYLIB_SONAME)
	ln -sf libraylib.so.$(RAYLIB_SONAME) $${DESTDIR}$(LIBPATH)/libraylib.so
	ldconfig

uninstall:
	rm -f $${DESTDIR}$(BINPATH)/$(PROJNAME)-server
	rm -f $${DESTDIR}$(BINPATH)/$(PROJNAME)-cli
	rm -f $${DESTDIR}$(BINPATH)/$(PROJNAME)-gui
	rm -f $${DESTDIR}$(LIBPATH)/libraylib.so
	rm -f $${DESTDIR}$(LIBPATH)/libraylib.so.$(RAYLIB_SONAME)
	rm -f $${DESTDIR}$(LIBPATH)/libraylib.so.$(RAYLIB_VERSION)
