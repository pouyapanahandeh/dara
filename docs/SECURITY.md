# Dara Security Architecture & Hardening

Dara is built with defense-in-depth protections for both interactive human developers and autonomous AI coding agents.

## Hardened Security Controls (`DARA-01` – `DARA-14`)

| Control ID | Protection Implemented |
| :--- | :--- |
| **DARA-01** | **Localhost Playground Hardening**: `web/server.py` binds strictly to `127.0.0.1`, generates a 256-bit cryptographic `X-Dara-Token` required on all `/api/*` calls, validates `Host` and `Origin` / `Sec-Fetch-Site` headers against DNS rebinding & cross-site requests, and enforces `Content-Type: application/json` + CSP headers. |
| **DARA-02** | **Recursive Command Guardrail Engine**: Normalizes executable basenames (`/bin/rm` → `rm`, `busybox rm`), strips wrapper commands and flags (`sudo -E`, `env -i`, `command -p`, `nice`, `timeout`), canonicalizes filesystem targets (`//`, `/./`, `$HOME`, `$PWD`), inspects normalized RHS pipe targets (`\| env bash`, `base64 -d \| sh`), blocks obfuscated `$CMD` executables, and recursively unwraps `sh -c`, `eval`, `xargs`, `find -delete`, `$()`, `` `...` ``, and subshells. |
| **DARA-03** | **Untrusted Repository & Terminal Escape Sanitization**: `git status` runs with `-c core.fsmonitor=false -c core.hooksPath=/dev/null`; all dynamic prompt inputs (`branch`, `cwd`, `cloud`, module outputs) strip C0/DEL/C1 control bytes (preventing ANSI/OSC 52/OSC 133 spoofing) and escape Zsh `%` (`%%`) and Bash `\`, `$`, `` ` `` prompt metacharacters. |
| **DARA-04** | **Module Runtime Verification & Sandboxing**: Enforces `^[A-Za-z0-9_-]{1,64}$` identifiers, canonical path containment on `entry`, blocks third-party shadowing of reserved built-ins, verifies `dara.lock` SHA-256 hashes *before* executing modules at runtime, scrubs `HOME` unless declared in `env_read`, and applies kernel `RLIMIT_FSIZE=0` + Python `-I` isolated mode so prompt modules cannot create or modify files on disk. |
| **DARA-05** | **Shell Adapter Escaping & Pre-Exec Hooks**: Single-quote escapes `DARA_BIN` paths in `dara init zsh\|bash\|fish`, and wires `dara guard` into Zsh `accept-line` ZLE widgets, Bash `extdebug` `DEBUG` traps, and Fish keybindings. |
| **DARA-06** | **Irreversible AI Agent Session Latch**: Snapshots agent/CI environment markers at startup so an agent session cannot downgrade via `mode human`, `dara run --mode human`, `unset ANTIGRAVITY`, or shell writes targeting `~/.config/dara` / `dara.lock`. |
| **DARA-07** | **Fail-Closed Verified Installer**: `installers/install.sh` validates `--version` syntax and aborts (`exit 1`) immediately if a release archive is missing `checksums.sha256` or fails SHA-256 verification (never falling back to an unverified clone on a mismatch). |
| **DARA-08** | **Owner-Only `0600`/`0700` Permissions**: `write_file_text`, SQLite `history.db` (plus `-wal`/`-shm`), and installer dotfile backups enforce `0600` file modes and `0700` directory modes regardless of ambient `umask`. |
| **DARA-09** | **Zero-ReDoS Linear + Expanded Secret Redaction**: Uses an `O(N)` linear scanner for PEM `PRIVATE KEY` blocks (eliminating regex backtracking), precompiled static regexes for AWS, GitHub, OpenAI, Anthropic, Google, Stripe, Slack, JWT, Bearer headers, URL basic-auth credentials, and both quoted and unquoted `ENV_SECRET` / JSON secret fields. |
| **DARA-10** | **Theme Isolation & SGR-Only Filter**: Restricts theme names to `[A-Za-z0-9_-]` (blocking path traversal and `config.toml` injection) and restricts custom theme raw ANSI strings strictly to SGR color parameters (`^\033\[[0-9;]{1,36}m$`). |
| **DARA-11** | **Race-Free Child Signal Handling**: Uses `sigaction` with `SA_RESTART` and masks `SIGINT` via `sigprocmask` while clearing `g_child_pid` and reaping children. |
| **DARA-12** | **SQLite `LIKE` Escaping & Bounded History**: Escapes `%`, `_`, and `\` with `ESCAPE '\'` in prefix suggestions and searches, and caps stored blocks to the latest 10,000 entries. |
| **DARA-13** | **Validated Module JSON Parser**: Replaces substring extraction with a structural JSON flat-object parser that validates syntax and strips control characters. |
| **DARA-14** | **Symlink-Safe Uninstaller**: Writes filtered dotfile contents back through existing inodes (`cat tmp > rc`) so GNU Stow / Nix Home Manager symlinks and file modes remain intact. |

## Important Architectural Note on Defense in Depth

Userland command guardrails (`dara guard`) catch accidental human mistakes and common destructive or policy-violating AI agent commands, **not** kernel-level containment against arbitrary compiled code or unrestricted scripting interpreters. When running untrusted autonomous agents, pair Dara's Agent Mode with OS-level container/VM or kernel sandboxing (macOS Seatbelt, Linux Landlock/namespaces).
