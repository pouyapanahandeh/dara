# Dara Module & Theme SDK

Dara is designed so anyone can build custom themes or prompt modules in minutes using **3 progressive tiers**.

## Tier 1: Declarative TOML (Zero Code)

Scaffold a new theme or declarative segment:
```bash
dara new theme sunset
dara new module my-badge --tier toml
```

Example `module.toml`:
```toml
[module]
name = "my-badge"
version = "0.1.0"
kind = "segment"
runtime = "toml"
description = "Shows active deployment stage"

[performance]
timeout_ms = 20

[permissions]
env_read = ["DEPLOY_ENV"]
fs_read = []
exec = []
network = false

[segment]
text = "[env:{env}]"
color = "cyan"
when_env = "DEPLOY_ENV"
```

## Tier 2: Script Modules (JSON Contract + Scrubbed Env)

```bash
dara new module jira-ticket --tier script
```

Dara passes the current `ContextSnapshot` JSON on `stdin` with an environment **scrubbed strictly to the keys declared in `permissions.env_read`** (plus `PATH`, `HOME`, `DARA_CWD`, `DARA_MODE`), enforced by a hard `timeout_ms` watchdog.

Your script prints either plain text or a JSON object on `stdout`:
```json
{"text": "✦ PROJ-42", "color": "purple"}
```

## Tier 3: Compiled Native Modules

```bash
dara new module fast-metric --tier compiled
```
Compile your binary into `bin/<name>` for sub-2 ms execution using the same JSON stdin/stdout contract.

## Testing & Integrity Auditing

```bash
# Run automated Human + Agent + latency + permission checks
dara test ~/.config/dara/modules/jira-ticket

# Pin SHA-256 checksums into ~/.config/dara/dara.lock
dara module lock

# Verify no installed module has been modified or requests unsafe permissions
dara module audit
```
