CXX ?= clang++
CXXFLAGS ?= -std=c++20 -O2 -Wall -Wextra -Isrc
LDFLAGS ?= -lsqlite3
UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Linux)
  LDFLAGS += -lutil -lpthread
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
	src/prompt/prompt.cpp \
	src/security/security.cpp \
	src/history/history.cpp \
	src/modules/modules.cpp \
	src/adapters/adapters.cpp \
	src/shell/shell.cpp

OBJS := $(SRCS:src/%.cpp=build/obj/%.o)
TARGET := build/dara

.PHONY: all clean test bench install uninstall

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
