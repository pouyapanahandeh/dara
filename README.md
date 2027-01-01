# Dara (دارا)

**A fast, secure, modular terminal shell and theme framework built for both humans and AI coding agents.**

Named after the Old Persian *Dārayavauš* ("upholder of order"), Dara gives humans a clean, sub-4ms terminal experience while giving AI coding agents structured, hang-free output and enterprise-grade safety guardrails.

[![CI](https://github.com/pouyapanahandeh/dara/actions/workflows/ci.yml/badge.svg)](https://github.com/pouyapanahandeh/dara/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/pouyapanahandeh/dara)](https://github.com/pouyapanahandeh/dara/releases/latest)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Tests: 102 Passing](https://img.shields.io/badge/tests-102%20passing-brightgreen.svg)

![Dara Terminal Interface](assets/dara_terminal_hero.png)

---

## Step 1: Install Dara

### Option 1: Homebrew (Recommended for macOS & Linux)
```bash
brew install pouyapanahandeh/tap/dara
```

### Option 2: One-Line Installer with `curl`
```bash
curl -fsSL https://raw.githubusercontent.com/pouyapanahandeh/dara/main/installers/install.sh | bash
```
- **Linux (`x86_64` / `arm64`)**: Downloads the prebuilt release binary and verifies its SHA-256 checksum automatically.
- **macOS**: Compiles cleanly from source in a few seconds using Xcode Command Line Tools (`xcode-select --install`).

To install and hook Dara into Zsh in one step (your existing `~/.zshrc` is backed up first):
```bash
curl -fsSL https://raw.githubusercontent.com/pouyapanahandeh/dara/main/installers/install.sh | bash -s -- --shell zsh
```

### Option 3: Build from Source (Offline-Friendly)
Requires only `clang++` or `g++` (C++20) and system `sqlite3`:
```bash
git clone https://github.com/pouyapanahandeh/dara.git
cd dara
./installers/install.sh
```

> **Note:** Installing Dara only installs the `dara` command. It does not change your current shell or prompt until you activate it in Step 2.
> If you used `install.sh` and `dara` is not found in a new terminal, add `export PATH="$HOME/.local/bin:$PATH"` to your shell profile.

---

## Step 2: Activate Dara

Choose whichever setup fits your workflow best:

### A. Try It Anytime (No Config Changes)
Just run `dara` whenever you want to enter Dara's native interactive shell:
```bash
dara            # Launch Dara's native shell
dara dev        # Preview all built-in themes and Agent Mode
dara doctor     # Check health, prompt speed, OS sandbox, and audit log
```

### B. Auto-Activate Inside Zsh, Bash, or Fish (Easiest for Daily Use)
Keep your existing shell and load Dara's prompt, theme, and guardrails automatically in every new window:

```bash
# macOS default (Zsh):
echo 'eval "$(dara init zsh)"' >> ~/.zshrc && source ~/.zshrc

# Bash:
echo 'eval "$(dara init bash)"' >> ~/.bashrc && source ~/.bashrc

# Fish:
echo 'dara init fish | source' >> ~/.config/fish/config.fish
```

### C. Make Dara Your Default Login Shell
If you want every new terminal window to open directly into Dara's native shell:
```bash
which dara | sudo tee -a /etc/shells
chsh -s "$(which dara)"
```
Alternatively, set the output of `which dara` as the custom startup command in your terminal app's profile settings (Ghostty, iTerm2, or macOS Terminal).

---

## Step 3: Get the Exact Obsidian Look (Like the Screenshot)

Dara's `obsidian` theme is enabled by default. You can confirm or switch themes anytime:
```bash
dara theme set obsidian
dara theme list
```

Because a shell theme controls the prompt and text colors, set your terminal app's window palette to match the screenshot:

| Setting | Value |
| :--- | :--- |
| **Background** | `#0B0F17` |
| **Foreground (Text)** | `#E2E8F0` |
| **Cursor** | `#60A5FA` |
| **Font** | `SF Mono` or `JetBrains Mono` (13-14 pt) |
| **Window Padding** | `16px` (optional, for extra breathing room) |

**Ghostty (`~/.config/ghostty/config`):**
```ini
font-family = SF Mono
font-size = 13.5
background = #0B0F17
foreground = #E2E8F0
cursor-color = #60A5FA
background-opacity = 0.94
background-blur-radius = 20
window-padding-x = 16
window-padding-y = 14
```

**iTerm2 / macOS Terminal:**
Open **Settings -> Profiles -> Colors**, set Background to `#0B0F17`, Foreground to `#E2E8F0`, Cursor to `#60A5FA`, and select **SF Mono** (13-14 pt) under **Text / Font**.

---

## Try the Interactive Web Playground

Preview themes, Agent Mode, Secret Redaction, and Security Guardrails in your browser before changing your shell:
```bash
git clone https://github.com/pouyapanahandeh/dara.git && cd dara
make && python3 web/server.py
# Open http://127.0.0.1:8787
```

---

## What Makes Dara Different

### Built for Humans
- **5 Built-In Themes**: `obsidian` (default), `minimal`, `cyber`, `paper` (light), and `agent-plain`, with automatic ASCII fallback and transient prompt collapse.
- **Native Interactive Shell**: Inline syntax highlighting, SQLite-backed ghost autosuggestions (`->` / `Ctrl-F`), Tab completion, and structured command blocks (`dara blocks`).
- **Fast and Lightweight**: Single C++20 binary (~420 KB), ~3.3 ms p50 cold prompt render, zero external runtime dependencies.

### Built for AI Coding Agents
- **Automatic Agent Detection**: Recognizes `ANTIGRAVITY`, `CLAUDE_CODE`, `CURSOR_AGENT`, `CODEX_CLI`, `AIDER`, `CI`, and `TERM=dumb`.
- **Zero-Hang Output**: Emits **OSC 133** markers (`A`, `B`, `C`, `D;<exit>`), sets `PAGER=cat` and `GIT_PAGER=cat`, disables color bloat, and keeps output clean and compact.
- **Structured JSON APIs & POSIX `-c`**: Use `dara context --json`, `dara run --json -- <cmd>`, `dara -c "<cmd>"` (drop-in `SHELL` for non-interactive agent harnesses), `dara blocks --json`, and `dara doctor --json`.
- **Irreversible Startup Latch**: Once an agent or CI marker is detected at startup, `DARA_MODE=human`, `--mode human`, and `config.toml` cannot downgrade the session or enable `permissive` mode.
- **Adapter Scope Note**: Zsh, Bash, and Fish adapters guard interactive human prompts. For non-interactive AI agent commands, route execution through `dara run`, `dara -c`, or Dara as `SHELL`.

### Modular Plugin & Theme SDK
Extend Dara in minutes using three tiers:
- **Tier 1 (Zero-Code TOML)**: `dara new theme sunset` or `dara new module my-badge --tier toml`
- **Tier 2 (Sandboxed Scripts)**: Python or shell scripts using a simple JSON stdin/stdout contract (`dara new module my-seg --tier script`)
- **Tier 3 (Compiled Native)**: Sub-2 ms native binaries (`dara new module fast-seg --tier compiled`)
- Built-in validation and full-directory SHA-256 integrity checks: `dara test <dir>`, `dara module lock`, `dara module audit`.

### Corporate & Security Ready
- **OS-Enforced Security Boundaries**:
  - **Fail-Closed OS-Kernel Module Sandbox**: Runs non-builtin modules inside Linux **Landlock LSM + seccomp-bpf** (with `AUDIT_ARCH`, `io_uring`, and `AF_UNIX` blocking) or macOS **Apple Seatbelt (`sandbox_init`)** with scoped metadata and minimal Mach services. Fails closed by default if the sandbox cannot start.
  - **Fail-Closed Central IT / MDM Policy**: Root-owned `/Library/Application Support/Dara/policy.toml` (macOS) or `/etc/dara/policy.toml` (Linux) locks config paths, strict agent rules, allowlists, and kernel sandboxing, and fails closed into strict mode if unreadable or malformed.
  - **Full-Directory Lockfile & Verified Supply Chain**: `dara.lock` hashes every file in a module directory; CI runs **ASan + UBSan** on every commit, with SHA-256 checksums, SPDX 2.3 SBOM (`sbom.spdx.json`), and SLSA attestations (`gh attestation verify`).
  - **Keyed Audit Log**: Append-only `0600` JSONL log (`audit.jsonl`) supporting optional keyed HMAC-SHA256 chaining (`policy.audit_hmac_key_path`) verified via `dara audit verify`.
- **Defense-in-Depth Safety Seatbelts** *(stop mistakes and common bypass patterns, complementing container/VM isolation rather than replacing it)*:
  - **Command Guardrails**: Blocks destructive commands (such as `rm -rf /`, `rm -rf /u*`, `find / -exec rm`, `doas`/`sudo`/`env -S` wrappers, pipes or here-strings into shells in agent mode, `git push --force origin main`, and prod `kubectl delete`) and warns clearly in production contexts.
  - **Pattern-Based Secret Redaction**: Redacts common secret formats (AWS, GitHub, OpenAI, Anthropic, Google, Stripe, Slack, JWT, Bearer, URL auth, PEM keys) to reduce accidental leaks in output and history. Does not replace OS isolation against deliberate encoding-based exfiltration (e.g. `base64`).

---

## Common Commands

| Command | Description |
| :--- | :--- |
| `dara` / `dara shell` | Start Dara's native interactive shell |
| `dara dev` | Preview all themes and Agent Mode |
| `dara theme list` / `set <name>` | View or switch active theme (`obsidian`, `minimal`, `cyber`, `paper`) |
| `dara context --json` | Print CWD, Git, runtime, cloud, and prod-warning context as JSON |
| `dara run --json -- <cmd>` | Run a command with policy checks, secret redaction, and block capture |
| `dara -c "<cmd>"` | POSIX-compatible guarded execution for AI agents and `SHELL` wrappers |
| `dara blocks --last 10 [--json]` | Show recent captured command blocks |
| `dara guard --json -- <cmd>` | Test what the security guardrail decides for a command |
| `dara new theme <name>` | Create a new custom TOML theme |
| `dara new module <name> --tier script` | Create a new modular prompt segment with tests |
| `dara test <module_dir>` | Validate a module's manifest, permissions, and speed budget |
| `dara module lock` / `audit` | Pin and verify SHA-256 hashes in `dara.lock` |
| `dara policy show [--json]` | Show the active corporate MDM/IT policy |
| `dara audit verify` / `tail` | Verify or view the SHA-256 hash-chained audit log |
| `dara doctor [--json]` | Check prompt speed, OS sandbox, policy, and audit chain health |

---

## Build, Test & Uninstall

```bash
make            # Build hardened native binary (build/dara)
make test       # Run all 102 automated tests (core, security, OS sandbox, MDM, audit)
make test-asan  # Run all 102 tests under AddressSanitizer + UndefinedBehaviorSanitizer
make bench      # Measure cold prompt render latency

# Clean uninstall (Homebrew)
brew uninstall dara

# Clean uninstall (install.sh; keeps config backups)
./installers/uninstall.sh

# Full zero-trace uninstall (also removes ~/.config/dara and history)
./installers/uninstall.sh --purge
```

---

## Documentation
- [Enterprise & Corporate Deployment Guide (MDM, OS Sandbox, SIEM Audit)](docs/ENTERPRISE.md)
- [Security Policy & Threat Model](SECURITY.md)
- [Security Hardening Reference (`DARA-01` to `DARA-14`)](docs/SECURITY.md)
- [Module & Theme SDK Guide](docs/MODULE_SDK.md)
- [AI Agent Protocol & JSON Schemas](docs/AGENT_PROTOCOL.md)
- [MIT License](LICENSE)
