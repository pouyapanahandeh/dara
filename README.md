<div align="center">

# Dara (دارا)

**A fast, secure, modular terminal shell and theme framework built for both humans and AI coding agents.**

[![CI](https://github.com/pouyapanahandeh/dara/actions/workflows/ci.yml/badge.svg)](https://github.com/pouyapanahandeh/dara/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/pouyapanahandeh/dara)](https://github.com/pouyapanahandeh/dara/releases/latest)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Tests: 141 Passing](https://img.shields.io/badge/tests-141%20passing-brightgreen.svg)
![Zero Runtime Deps](https://img.shields.io/badge/deps-C%2B%2B20%20%2B%20SQLite-blue.svg)

</div>

Named after the Old Persian *Dārayavauš* ("upholder of order"), **Dara** gives human developers a fast, customizable terminal experience while automatically switching to clean, structured, hang-free output for AI coding agents, backed by fail-closed OS-kernel sandboxing and corporate policy controls.

![Dara Terminal Interface](assets/dara_terminal_hero.png)

---

## Quick Navigation
- [At a Glance](#at-a-glance)
- [Step 1: Install Dara](#step-1-install-dara)
- [Step 2: Activate Dara](#step-2-activate-dara)
- [Step 3: Themes & the Obsidian Look](#step-3-themes--the-obsidian-look)
- [Core Features Explained](#core-features-explained)
- [Interactive Web Playground](#interactive-web-playground)
- [Command Reference](#command-reference)
- [Build, Test & Uninstall](#build-test--uninstall)
- [Documentation](#documentation)
- [Support Dara](#support-dara)

---

## At a Glance

| Who It Is For | What Dara Gives You |
| :--- | :--- |
| **Humans** | 5 built-in themes, inline syntax highlighting, SQLite ghost autosuggestions, structured command blocks, ~3.3 ms Linux / sub-25 ms macOS cold prompt, and optional Zsh/Bash/Fish adapters. |
| **AI Coding Agents** | Automatic detection (`ANTIGRAVITY`, `CLAUDE_CODE`, `CURSOR_AGENT`, `CODEX_CLI`, `AIDER`, `CI`), OSC 133 markers, no blocking pagers, structured JSON APIs, POSIX `dara -c`, and an irreversible startup latch. |
| **Developers** | 3-tier modular SDK (zero-code TOML, sandboxed Python/Shell scripts, or compiled native binaries) with `dara new`, `dara test`, and full-directory SHA-256 `dara.lock` verification. |
| **Security & IT Teams** | Fail-closed OS-kernel module sandboxing (Linux Landlock + seccomp, macOS Apple Seatbelt), fail-closed root-owned MDM policy, keyed HMAC-SHA256 audit logs, destructive command guardrails, secret redaction, ASan+UBSan CI, SPDX SBOM, and SLSA attestations. |

---

## Step 1: Install Dara

### Option 1: Homebrew (Recommended for macOS & Linux)
```bash
brew install pouyapanahandeh/tap/dara
```
To upgrade later:
```bash
brew update && brew upgrade dara
```

### Option 2: One-Line Installer (`curl` or `wget`)
```bash
curl -fsSL https://raw.githubusercontent.com/pouyapanahandeh/dara/main/installers/install.sh | bash
```
Or with `wget`:
```bash
wget -qO- https://raw.githubusercontent.com/pouyapanahandeh/dara/main/installers/install.sh | bash
```
- **Linux (`x86_64` / `arm64`)**: Downloads the prebuilt release tarball, verifies its SHA-256 checksum against `checksums.sha256` (fail-closed), and verifies SLSA build provenance automatically when `gh` is signed in.
- **macOS**: Resolves the latest published release tag (never unpinned `main`) and builds natively in seconds using Xcode Command Line Tools (`xcode-select --install`).

Install and hook into Zsh in a single step (your existing `~/.zshrc` is backed up to `0600` first):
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

> **Good to know:** Installing Dara only installs the `dara` binary. It does **not** change your existing shell or prompt until you activate it in Step 2.
> If you used `install.sh` and `dara` is not found in a new terminal, add `export PATH="$HOME/.local/bin:$PATH"` to your shell profile.

---

## Step 2: Activate Dara

Pick the workflow that fits you best:

### A. Run on Demand (Zero Config Changes)
Launch Dara's native interactive shell whenever you want:
```bash
dara            # Start Dara's native shell
dara dev        # Preview all built-in themes and Agent Mode
dara doctor     # Check prompt latency, OS sandbox, policy, and audit log
```

### B. Auto-Activate Inside Zsh, Bash, or Fish (Easiest Daily Setup)
Keep your existing shell and load Dara's prompt, themes, and interactive command guard in every new terminal window (uses Dara's canonical absolute binary path to prevent `PATH` shadowing):

```bash
# macOS default (Zsh):
echo 'eval "$(dara init zsh)"' >> ~/.zshrc && source ~/.zshrc

# Bash:
echo 'eval "$(dara init bash)"' >> ~/.bashrc && source ~/.bashrc

# Fish:
echo 'dara init fish | source' >> ~/.config/fish/config.fish
```

### C. Set Dara as Your Default Login Shell
Open every new terminal window directly into Dara's full native shell (with inline syntax highlighting, ghost autosuggestions, and command blocks):
```bash
which dara | sudo tee -a /etc/shells
chsh -s "$(which dara)"
```
Alternatively, set the path from `which dara` as the custom startup command in Ghostty, iTerm2, or macOS Terminal profile settings.

---

## Step 3: Themes & the Obsidian Look

Dara ships with 5 built-in themes: `obsidian` (default), `minimal`, `cyber`, `paper` (light), and `agent-plain`.

### Switching or Creating Themes
```bash
dara dev                  # Preview all built-in themes side by side
dara theme list           # List available themes
dara theme set obsidian   # Switch permanently (saved in ~/.config/dara/config.toml)
dara --theme cyber        # Try a theme for one session only
dara new theme sunset     # Create a custom TOML theme in ~/.config/dara/themes/
```
Inside an active `dara` native shell, you can also switch live by typing `theme cyber` or `theme minimal`.

### Match the Screenshot's Obsidian Window Palette
A shell theme controls the prompt and text colors. To match the window styling in the hero screenshot, set these colors in your terminal app:

| Setting | Value |
| :--- | :--- |
| **Background** | `#0B0F17` |
| **Foreground (Text)** | `#E2E8F0` |
| **Cursor** | `#60A5FA` |
| **Font** | `SF Mono` or `JetBrains Mono` (13.5-14 pt) |
| **Window Padding** | `16px` (optional) |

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
Open **Settings -> Profiles -> Colors**, set Background to `#0B0F17`, Foreground to `#E2E8F0`, Cursor to `#60A5FA`, and choose **SF Mono** (13-14 pt) under **Text / Font**.

---

## Core Features Explained

### 1. Native Interactive Shell for Humans
- **Fast C++20 Single Binary**: Zero third-party runtime dependencies beyond system `libsqlite3`.
- **Smart Line Editor**: Inline syntax highlighting, Tab completion, transient prompt collapse, and SQLite-backed ghost autosuggestions (`->` or `Ctrl-F`).
- **Structured Command Blocks**: Every command records exit code, duration, Git branch, CWD, and redacted output preview so you can inspect recent work via `dara blocks`.
- **Safe Prompt Context**: Displays CWD, Git status, detected runtimes (`rust`, `node`, `python`, `go`, `cpp`, `docker`), and cloud/Kubernetes production warnings. Verifies Git repo ownership and blocks executable `.git/config` hooks/filters (`filter.*`, `fsmonitor`, `textconv`, `include`) so `cd`-ing into an untrusted repository never runs arbitrary code.

### 2. First-Class AI Coding Agent Mode
- **Automatic Detection**: Recognizes `ANTIGRAVITY`, `ANTIGRAVITY_AGENT`, `CLAUDE_CODE`, `CURSOR_AGENT`, `CODEX_CLI`, `AIDER`, `WINDSURF_AGENT`, `OPENHANDS`, `CI`, `GITHUB_ACTIONS`, and `TERM=dumb`.
- **Hang-Free & Deterministic Output**: Emits **OSC 133** semantic markers (`A`, `B`, `C`, `D;<exit>`), exports `PAGER=cat`, `GIT_PAGER=cat`, `NO_COLOR=1`, and `DEBIAN_FRONTEND=noninteractive`, and collapses decorative prompt glyphs.
- **Machine-Readable APIs & POSIX `-c`**:
  - `dara context --json` for CWD, Git, runtime, cloud, and prod-warning metadata.
  - `dara run --json -- <cmd>` for guarded execution with secret redaction and SQLite block capture.
  - `dara -c "<cmd>"` for drop-in POSIX `SHELL` integration with non-interactive AI agent harnesses.
- **Irreversible Startup Latch**: Once an agent or CI marker is present at startup, `DARA_MODE=human`, `--mode human`, `config.toml`, and `unset` cannot downgrade the session or enable `permissive` mode.
- **Adapter Scope**: Zsh, Bash, and Fish adapters guard interactive human prompts. For non-interactive AI agent commands, route execution through `dara run`, `dara -c`, or Dara as `SHELL`.

### 3. 3-Tier Modular Plugin & Theme SDK
Build custom prompt segments and themes without fighting fragile shell scripts:
- **Tier 1 (Declarative TOML, Zero Code)**: `dara new theme sunset` or `dara new module my-badge --tier toml`.
- **Tier 2 (Sandboxed Script Modules)**: Python or shell scripts using a simple JSON stdin/stdout contract (`dara new module my-seg --tier script`, defaulting to least-privilege `fs_read = []`).
- **Tier 3 (Compiled Native Modules)**: Native binaries for sub-2 ms custom segments (`dara new module fast-seg --tier compiled`).
- **Full-Directory Integrity (`dara.lock`)**: `dara module lock` hashes every file (path, permissions, and contents) recursively inside each module directory and rejects escaping symlinks. Modules combining `network = true` with `fs_read` require explicit approval via `dara module lock --allow-network`.

### 4. Security Architecture (OS Boundaries vs. Safety Seatbelts)

Dara clearly separates **hard OS-enforced boundaries** from **defense-in-depth safety seatbelts**:

#### OS-Enforced Security Boundaries
- **Fail-Closed Kernel Module Sandbox**: Non-builtin modules run inside **Linux Landlock LSM + seccomp-bpf** (verifying `AUDIT_ARCH` and blocking `io_uring_setup`, `socketcall`, and `AF_UNIX`/`AF_INET`/`AF_INET6`/`AF_PACKET` when `network = false`) or **macOS Apple Seatbelt** (minimal Mach allowlist blocking clipboard IPC, scoped metadata, denied file writes and network). Fails closed by default if the sandbox cannot start.
- **Strict Module Trust & `fs_read` Allowlist**: Only compiled-in native segments or root-owned immutable directories are treated as builtin. User-writable folders always go through `dara.lock` and corporate allowlists. Canonical path checks reject `/`, `$HOME`, `$HOME` ancestors (`/Users`, `/home`), and sensitive credential directories (`.ssh`, `.aws`, `.gnupg`, `.kube`, `.docker`, `.config`, `.netrc`, `Library/Keychains`).
- **Fail-Closed Central IT / MDM Policy**: Root-owned `/Library/Application Support/Dara/policy.toml` (macOS) or `/etc/dara/policy.toml` (Linux) locks config/data paths, strict agent mode, module allowlists, and sandboxing. If a system policy exists but is unreadable, symlinked, writable, or malformed, Dara fails closed into strict locked mode.
- **Keyed Audit Log**: Append-only `0600` JSONL log (`audit.jsonl`) supporting optional keyed **HMAC-SHA256** chaining (`policy.audit_hmac_key_path`) verified via `dara audit verify`.
- **Verified Supply Chain**: Tested on every commit under **ASan + UBSan** with hardened compiler flags, least-privilege SHA-pinned CI workflows, SHA-256 checksums, SPDX 2.3 SBOM (`sbom.spdx.json`), and SLSA attestations (`gh attestation verify`).

#### Defense-in-Depth Safety Seatbelts
*These catch mistakes and common bypass patterns. They complement OS container/VM isolation rather than replacing it against a fully adversarial local shell.*
- **Command Guardrails**: Blocks destructive commands (`rm -rf /`, `rm -rf /u*`, `find / -exec rm`, `sudo`/`doas`/`env -S`/`caffeinate` wrappers, arbitrary pipes or here-strings into shells in agent mode, `git push --force origin main`, prod `kubectl delete`/`terraform destroy`, and strict-mode reads of `.ssh`/`.aws`/`.gnupg`/`.kube`/Keychains).
- **Pattern-Based Secret Redaction**: Redacts common secret formats (AWS, GitHub, OpenAI, Anthropic, Google, Stripe, Slack, JWT, Bearer headers, URL basic-auth credentials, PEM private keys, and quoted/unquoted `ENV_SECRET` assignments) in output and excludes secret-bearing commands from persistent history. Does not prevent intentional encoding-based exfiltration (such as `base64` or `rev`).

---

## Interactive Web Playground

Test themes, OSC 133 Agent Mode, Secret Redaction, and Security Guardrails in your browser before changing your shell:
```bash
git clone https://github.com/pouyapanahandeh/dara.git && cd dara
make && python3 web/server.py
```
The server binds strictly to `127.0.0.1` and prints an authenticated launch URL (`http://127.0.0.1:8787/?token=...`) to your terminal. Unauthenticated requests return `401 Unauthorized`, and corporate policies can disable it via `disable_web_playground = true`.

---

## Command Reference

| Command | Description |
| :--- | :--- |
| `dara` / `dara shell` | Launch Dara's native interactive shell |
| `dara dev` | Preview all built-in themes and Agent Mode |
| `dara theme list` / `set <name>` | View or switch active theme (`obsidian`, `minimal`, `cyber`, `paper`) |
| `dara init <zsh\|bash\|fish>` | Generate a shell adapter script using Dara's canonical binary path |
| `dara context --json` | Print CWD, Git, runtime, cloud, and prod-warning context as JSON |
| `dara run --json -- <cmd>` | Run a command with guardrails, secret redaction, and block capture |
| `dara -c "<cmd>"` | POSIX-compatible guarded execution for AI agents and `SHELL` wrappers |
| `dara blocks --last 10 [--json]` | Inspect recent captured command blocks |
| `dara guard --json -- <cmd>` | Check what the command guardrail decides for any command |
| `dara new theme <name>` | Scaffold a custom TOML theme |
| `dara new module <name> --tier script` | Scaffold a Tier-1/2/3 module with manifest and test fixture |
| `dara test <module_dir>` | Validate a module's manifest, permissions, and latency budget |
| `dara module list` / `lock` / `audit` | List modules, pin full-directory SHA-256 hashes (`--allow-network` if needed), or audit integrity |
| `dara policy show [--json]` | Inspect the active corporate MDM/IT policy and fail-closed status |
| `dara audit verify` / `tail` | Verify or inspect the SHA-256 / HMAC-SHA256 hash-chained audit log |
| `dara doctor [--json]` | Check prompt latency, OS sandbox, managed policy, and audit chain health |

---

## Build, Test & Uninstall

```bash
make            # Build hardened native binary (build/dara)
make test       # Run all 141 automated tests (core, security DARA-01..28, OS sandbox, MDM, audit)
make test-asan  # Run all 141 tests under AddressSanitizer + UndefinedBehaviorSanitizer
make bench      # Measure cold prompt render latency

# Clean uninstall (Homebrew)
brew uninstall dara

# Clean uninstall (install.sh; preserves dotfile symlinks and keeps config backups)
./installers/uninstall.sh

# Full zero-trace uninstall (also removes ~/.config/dara and history)
./installers/uninstall.sh --purge
```

---

## Documentation
- [Enterprise & Corporate Deployment Guide (MDM, OS Sandbox, SIEM Audit)](docs/ENTERPRISE.md)
- [Security Policy & Threat Model](SECURITY.md)
- [Security Hardening Reference (`DARA-01` to `DARA-29`)](docs/SECURITY.md)
- [Module & Theme SDK Guide](docs/MODULE_SDK.md)
- [AI Agent Protocol & JSON Schemas](docs/AGENT_PROTOCOL.md)
- [MIT License](LICENSE)

---

## Support Dara

Dara is free and open source under the MIT License. If Dara saves you time or helps your workflow, you can support ongoing development by scanning the QR code below or visiting [Buy Me a Coffee](https://www.buymeacoffee.com/panahandehm):

<p align="center">
  <a href="https://www.buymeacoffee.com/panahandehm">
    <img src="assets/support_qr.png" alt="Support Dara on Buy Me a Coffee" width="200" />
  </a>
</p>
