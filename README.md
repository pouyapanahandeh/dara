# Dara (دارا) — Modular, Fast, Secure Terminal for Humans & AI Agents

> Named after Old Persian ***Dārayavauš*** (*"upholder of the good / order"*), **Dara** is an ultra-fast, zero-dependency compiled terminal shell and modular theme/plugin framework built for **both humans and AI coding agents**.

[![CI](https://github.com/pouyapanahandeh/dara/actions/workflows/ci.yml/badge.svg)](https://github.com/pouyapanahandeh/dara/actions/workflows/ci.yml)

---

## One-Line Installation

### macOS & Linux (Verified Installer)
```bash
curl -fsSL https://raw.githubusercontent.com/pouyapanahandeh/dara/main/installers/install.sh | bash
```

Install with optional **Zsh**, **Bash**, or **Fish** adapter hook automatically configured (backs up your existing rc file first):
```bash
curl -fsSL https://raw.githubusercontent.com/pouyapanahandeh/dara/main/installers/install.sh | bash -s -- --shell zsh
```

### Homebrew (from source formula)
```bash
brew install --HEAD https://raw.githubusercontent.com/pouyapanahandeh/dara/main/Formula/dara.rb
```

### Localhost Live Playground
Want to try themes, OSC 133 Agent Mode, Secret Redaction, and AST Guardrails in your browser?
```bash
git clone https://github.com/pouyapanahandeh/dara.git && cd dara
make && python3 web/server.py
# Open http://127.0.0.1:8787
```

---

## Highlights

- **Primary Native Interactive Shell (`dara`)**:
  - Raw-mode line editor (`termios`) with inline syntax highlighting, SQLite-backed ghost autosuggestions (`→` / `Ctrl-F`), Tab completion, history browsing, and transient prompt collapse.
  - Native PTY command execution (`forkpty`) with structured command block capture and built-ins (`cd`, `export`, `unset`, `alias`, `theme`, `mode`, `blocks`, `history`, `help`).
- **Optional Cross-Shell Adapters**: Prefer keeping Zsh, Bash, or Fish? Enable Dara in one line:
  - Zsh: `eval "$(dara init zsh)"`
  - Bash: `eval "$(dara init bash)"`
  - Fish: `dara init fish | source`
- **Dual Human + AI Agent Intelligence**:
  - Auto-detects AI agents (`ANTIGRAVITY`, `ANTIGRAVITY_AGENT`, `CLAUDE_CODE`, `CURSOR_AGENT`, `CODEX_CLI`, `AIDER`, `TERM=dumb`) and CI (`CI`, `GITHUB_ACTIONS`).
  - Emits **OSC 133** semantic shell markers (`A`, `B`, `C`, `D;<exit>`), exports zero-hang env defaults (`PAGER=cat`, `GIT_PAGER=cat`, `NO_COLOR=1`), and provides structured JSON APIs (`dara context --json`, `dara run --json`, `dara blocks --json`, `dara doctor --json`).
- **Security by Default**:
  - Shell AST guardrail catches catastrophic `rm -rf /`, `curl ... | bash`, `git push --force origin main`, `chmod -R 777`, raw disk writes, and prod `kubectl delete` / `terraform destroy` (typed confirmation in Human Mode; hard policy denial in Agent Mode).
  - Real-time secret scanner (AWS, OpenAI, GitHub, Google, Stripe, private keys, env secrets) redacts leaked tokens in `dara run --json` / SQLite blocks and excludes secret-bearing commands from persistent history.
  - SHA-256 `dara.lock` module verification (`dara module lock` & `dara module audit`).
- **Ultra-Fast & Zero Dependencies**:
  - Compiled C++20 native binary (~409 KB) linked only against system `libsqlite3`.
  - **~4.8 ms p50 cold-start prompt latency** (0 ms internal render).
- **Hyper-Modular 3-Tier SDK**:
  - Build custom themes or prompt segments in **Tier 1 (Declarative TOML)**, **Tier 2 (Python/Shell script with JSON contract & scrubbed env)**, or **Tier 3 (Compiled native binaries)**.

---

## Everyday Commands

| Command | Description |
| :--- | :--- |
| `dara` / `dara shell` | Launch the Primary Native Interactive Shell |
| `dara dev` | Live terminal preview of all themes + Agent Mode |
| `dara theme list` / `set <name>` | Switch between `obsidian`, `minimal`, `cyber`, `paper`, `agent-plain`, or custom themes |
| `dara context --json` | Machine-readable CWD, Git, runtimes, cloud & prod-warning snapshot |
| `dara run --json -- <cmd>` | Policy-checked command execution with secret redaction & SQLite block capture |
| `dara blocks --last 10 --json` | Query captured command blocks from SQLite |
| `dara guard --json -- <cmd>` | Inspect AST security guardrail decision for any command |
| `dara new module <name> --tier script` | Scaffold a new Tier-1/2/3 module with manifest & tests |
| `dara new theme <name>` | Scaffold a custom TOML theme |
| `dara test <module_dir>` | Run automated Human/Agent, permission, and latency checks |
| `dara module lock` / `audit` | Pin and verify SHA-256 checksums in `dara.lock` |
| `dara doctor [--json]` | Run installation, latency, and security diagnostics |

---

## Build, Test & Uninstall Locally

```bash
make          # Compile build/dara (clang++/g++ C++20 + system sqlite3)
make test     # Run 46 end-to-end automated tests
make bench    # Benchmark cold prompt render latency

# Clean zero-trace uninstall
./installers/uninstall.sh          # Removes binary & shell hooks (keeps config backups)
./installers/uninstall.sh --purge  # Also removes ~/.config/dara & history
```

---

## Documentation
- [Enterprise & Corporate Deployment Guide (MDM, OS Sandbox, SIEM Audit)](docs/ENTERPRISE.md)
- [Security Policy & Threat Model](SECURITY.md)
- [Security Architecture & Hardening (`DARA-01` – `DARA-14`)](docs/SECURITY.md)
- [Module & Theme SDK Guide](docs/MODULE_SDK.md)
- [AI Agent Protocol & JSON Schemas](docs/AGENT_PROTOCOL.md)
- [MIT License](LICENSE)
