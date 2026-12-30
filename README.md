# Dara (دارا)

**A fast, secure, ultra-modular terminal shell and theme framework built for both humans and AI coding agents.**

> Named after Old Persian ***Dārayavauš*** (*"upholder of the good / order"*). Zero third-party runtime dependencies, ~3.3 ms prompt rendering, OS-kernel module sandboxing, and native AI-agent support out of the box.

[![CI](https://github.com/pouyapanahandeh/dara/actions/workflows/ci.yml/badge.svg)](https://github.com/pouyapanahandeh/dara/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/pouyapanahandeh/dara)](https://github.com/pouyapanahandeh/dara/releases/latest)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Tests: 102 Passing](https://img.shields.io/badge/tests-102%20passing-brightgreen.svg)

---

## Install in 10 Seconds

### 1. Homebrew (macOS & Linux — Easiest)
```bash
brew install pouyapanahandeh/tap/dara
```

### 2. One-Line Install with `curl` (macOS & Linux)
```bash
curl -fsSL https://raw.githubusercontent.com/pouyapanahandeh/dara/main/installers/install.sh | bash
```
- **Linux (`x86_64` / `arm64`)**: Downloads the prebuilt `v0.1.0` binary from GitHub Releases and verifies its SHA-256 against `checksums.sha256` (no compiler needed).
- **macOS**: Compiles cleanly from source in ~5s using Xcode Command Line Tools (or use Homebrew above).

Want to also hook Dara into your existing **Zsh**, **Bash**, or **Fish** shell (automatically backs up your rc file first)?
```bash
curl -fsSL https://raw.githubusercontent.com/pouyapanahandeh/dara/main/installers/install.sh | bash -s -- --shell zsh
```

### 3. One-Line Install with `wget`
```bash
wget -qO- https://raw.githubusercontent.com/pouyapanahandeh/dara/main/installers/install.sh | bash
```

### 4. Build from Source (Offline-Friendly)
Requires only `clang++` or `g++` (C++20) and system `sqlite3`:
```bash
git clone https://github.com/pouyapanahandeh/dara.git
cd dara
./installers/install.sh
```

> **Verify Release Provenance (Optional):** Every release includes SHA-256 checksums, an SPDX 2.3 SBOM (`sbom.spdx.json`), and SLSA attestations:
> ```bash
> gh attestation verify dara-linux-x86_64.tar.gz --repo pouyapanahandeh/dara
> ```
>
> **PATH Note:** `install.sh` installs to `~/.local/bin/dara` by default. If `dara` isn't found in a new terminal, add `export PATH="$HOME/.local/bin:$PATH"` to your shell profile (or pass `--prefix /usr/local`).

---

## 30-Second Quick Start

Dara works in **two modes** — use it as your primary shell, or keep Zsh/Bash/Fish and use Dara as a drop-in adapter:

### Mode 1: Primary Native Shell (Recommended)
```bash
dara            # Launch Dara's native interactive shell
dara dev        # Preview all built-in themes + Agent Mode
dara doctor     # Verify health, prompt latency, OS sandbox & audit chain
```

### Mode 2: Drop-In Zsh / Bash / Fish Adapter (Optional)
Add one line to your shell config file:
```bash
# Zsh (~/.zshrc)
eval "$(dara init zsh)"

# Bash (~/.bashrc)
eval "$(dara init bash)"

# Fish (~/.config/fish/config.fish)
dara init fish | source
```

### Try the Localhost Web Playground
Test themes, OSC 133 Agent Mode, Secret Redaction, and AST Guardrails interactively in your browser:
```bash
git clone https://github.com/pouyapanahandeh/dara.git && cd dara
make && python3 web/server.py
# Open http://127.0.0.1:8787
```

---

## Why Humans, AI Agents & Security Teams Choose Dara

### For Humans
- **5 Built-In Themes**: `obsidian` (default), `minimal`, `cyber`, `paper` (light), and `agent-plain`, with automatic Unicode/ASCII fallback and transient prompt collapse.
- **Native Interactive Shell**: Raw-mode line editor with inline syntax highlighting, SQLite-backed ghost autosuggestions (`→` / `Ctrl-F`), Tab completion, and structured command blocks (`dara blocks`).
- **Blazing Fast**: Compiled C++20 single binary (~420 KB), **~3.3 ms p50 cold prompt latency**, zero external runtimes.

### For AI Coding Agents
- **Auto-Detection**: Automatically detects `ANTIGRAVITY`, `CLAUDE_CODE`, `CURSOR_AGENT`, `CODEX_CLI`, `AIDER`, `CI`, and `TERM=dumb`.
- **Zero-Hang & Token-Efficient**: Emits **OSC 133** semantic markers (`A`, `B`, `C`, `D;<exit>`), exports `PAGER=cat`, `GIT_PAGER=cat`, `NO_COLOR=1`, and collapses decorative prompt bloat.
- **Structured Machine API**: `dara context --json`, `dara run --json -- <cmd>`, `dara blocks --json`, `dara doctor --json` — with automatic secret redaction before output reaches the model.
- **Irreversible Agent Latch**: Agent sessions cannot downgrade themselves via `mode human`, `dara run --mode human`, `unset`, or tampering with `~/.config/dara`.

### For Developers & Contributors (3-Tier Modular SDK)
Build and share custom themes or prompt segments in minutes:
- **Tier 1 — Declarative TOML** (zero code): `dara new theme sunset` / `dara new module my-badge --tier toml`
- **Tier 2 — Script Modules** (Python/Shell JSON stdin/stdout contract): `dara new module my-seg --tier script`
- **Tier 3 — Compiled Modules** (native binaries): `dara new module fast-seg --tier compiled`
- Built-in testing & integrity tools: `dara test <dir>`, `dara module lock`, `dara module audit`.

### For Corporate & Security Teams
- **OS-Kernel Module Sandbox**: Runs non-builtin modules inside **Linux Landlock LSM + seccomp-bpf** or **macOS Apple Seatbelt (`sandbox_init`)** — enforcing `permissions.fs_read`, blocking all file writes, and blocking network sockets when `network = false`.
- **Command Guardrails & Secret Hygiene**: Catches destructive commands (`rm -rf /`, `sudo -E rm -rf /`, `sh -c '...'`, `git push --force origin main`, `curl | bash`, prod `kubectl delete`), redacts leaked secrets (AWS, GitHub, OpenAI, Anthropic, Google, Stripe, Slack, JWT, Bearer, URL auth, PEM keys), and excludes secret commands from persistent history.
- **Central MDM / IT Policy**: Root-owned `/Library/Application Support/Dara/policy.toml` (macOS) or `/etc/dara/policy.toml` (Linux) overrides user config to lock strict agent mode, allowlist modules, require kernel sandboxing, and add org-wide command denylists.
- **Tamper-Evident SIEM Audit Log**: Append-only `0600` JSONL log (`audit.jsonl`) with per-entry SHA-256 hash chaining verified via `dara audit verify`.
- **Memory-Safe & Hardened**: Compiled with `-fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wformat-security` (+ PIE & full RELRO on Linux) and tested on every commit under **ASan + UBSan**.

---

## Command Reference

| Command | What It Does |
| :--- | :--- |
| `dara` / `dara shell` | Launch the Primary Native Interactive Shell |
| `dara dev` | Preview all themes and Agent Mode live |
| `dara theme list` / `set <name>` | View or switch active theme (`obsidian`, `minimal`, `cyber`, `paper`) |
| `dara context --json` | Machine-readable CWD, Git, runtime, cloud & prod-warning snapshot |
| `dara run --json -- <cmd>` | Policy-enforced execution with secret redaction & SQLite block capture |
| `dara blocks --last 10 [--json]` | Inspect recent captured command blocks |
| `dara guard --json -- <cmd>` | Check AST security guardrail decision for any command |
| `dara new module <name> --tier script` | Scaffold a new Tier-1/2/3 module with manifest & tests |
| `dara new theme <name>` | Scaffold a custom TOML theme |
| `dara test <module_dir>` | Validate manifest, permissions, and latency budget |
| `dara module lock` / `audit` | Pin and verify SHA-256 checksums in `dara.lock` |
| `dara policy show [--json]` | Inspect active corporate MDM/IT managed policy |
| `dara audit verify` / `tail` | Verify or view the SHA-256 hash-chained SIEM audit log |
| `dara doctor [--json]` | Check health, prompt latency, OS sandbox, policy & audit chain |

---

## Build, Test & Uninstall

```bash
make            # Build hardened native binary (build/dara)
make test       # Run all 102 automated tests (core, security, OS sandbox, MDM, audit)
make test-asan  # Run all 102 tests under AddressSanitizer + UndefinedBehaviorSanitizer
make bench      # Benchmark cold prompt render latency

# Clean uninstall (preserves dotfile symlinks and keeps config backups)
./installers/uninstall.sh

# Full zero-trace uninstall (also removes ~/.config/dara & history)
./installers/uninstall.sh --purge
```

---

## Documentation
- [Enterprise & Corporate Deployment Guide (MDM, OS Sandbox, SIEM Audit)](docs/ENTERPRISE.md)
- [Security Policy & Threat Model](SECURITY.md)
- [Security Hardening Reference (`DARA-01` – `DARA-14`)](docs/SECURITY.md)
- [Module & Theme SDK Guide](docs/MODULE_SDK.md)
- [AI Agent Protocol & JSON Schemas](docs/AGENT_PROTOCOL.md)
- [MIT License](LICENSE)
