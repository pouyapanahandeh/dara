CXX ?= clang++
HARDEN_FLAGS := -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fno-strict-overflow -Wformat=2 -Wformat-security
CXXFLAGS ?= -std=c++20 -O2 -Wall -Wextra $(HARDEN_FLAGS) -Isrc
LDFLAGS ?= -lsqlite3
UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Linux)
  CXXFLAGS += -fPIE
  LDFLAGS += -pie -Wl,-z,relro -Wl,-z,now -lutil -lpthread
endif

PREFIX ?= $(HOME)/.local
BINDIR ?= $(PREFIX)/bin
DATADIR ?= $(PREFIX)/share/dara

SRCS := \
	src/main.cpp \
	src/common/util.cpp \
	src/common/toml.cpp \
	src/core/config.cpp \
	src/core/context.cpp \
	src/core/policy.cpp \
	src/prompt/prompt.cpp \
	src/security/security.cpp \
	src/security/sandbox.cpp \
	src/security/audit.cpp \
	src/history/history.cpp \
	src/modules/modules.cpp \
	src/adapters/adapters.cpp \
	src/shell/shell.cpp

OBJS := $(SRCS:src/%.cpp=build/obj/%.o)
TARGET := build/dara

.PHONY: all clean test test-asan bench install uninstall

all: $(TARGET)

$(TARGET): $(OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -o $@ $(OBJS) $(LDFLAGS)
	@echo "Built $(TARGET)"

build/obj/%.o: src/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

test: $(TARGET)
	@bash tests/run_tests.sh "$(CURDIR)/$(TARGET)"

test-asan: clean
	$(MAKE) CXX=$(CXX) CXXFLAGS="-std=c++20 -O1 -g -Wall -Wextra -Isrc -fsanitize=address,undefined -fno-omit-frame-pointer" LDFLAGS="-fsanitize=address,undefined -lsqlite3 $(if $(filter Linux,$(UNAME_S)),-lutil -lpthread,)" all
	@DARA_SKIP_LATENCY_CHECK=1 ASAN_OPTIONS="detect_leaks=0:halt_on_error=1" UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1" bash tests/run_tests.sh "$(CURDIR)/$(TARGET)"

bench: $(TARGET)
	@echo "Benchmarking 20 cold prompt renders..."
	@python3 -c 'import subprocess, time; t=sorted((lambda s: (subprocess.run(["./build/dara","prompt","--mode","human"], stdout=subprocess.DEVNULL, check=True), (time.perf_counter()-s)*1000)[1])(time.perf_counter()) for _ in range(20)); print(f"Cold CLI prompt: min={t[0]:.2f}ms p50={t[10]:.2f}ms p95={t[18]:.2f}ms")'

install: $(TARGET)
	@mkdir -p "$(BINDIR)" "$(DATADIR)"
	@cp "$(TARGET)" "$(BINDIR)/dara"
	@chmod 0755 "$(BINDIR)/dara"
	@cp -R builtins "$(DATADIR)/"
	@echo "Installed dara -> $(BINDIR)/dara"

uninstall:
	@rm -f "$(BINDIR)/dara"
	@rm -rf "$(DATADIR)"
	@echo "Removed dara from $(BINDIR)"

clean:
	@rm -rf build
