# Dara AI Agent Protocol

Dara treats AI coding agents and CI harnesses as first-class terminal citizens.

## Automatic Detection

Session mode resolves in priority order:
1. CLI flag `--mode <human|agent|ci|hybrid>`
2. Environment variable `DARA_MODE`
3. `~/.config/dara/config.toml` (`general.mode`)
4. Agent environment markers: `ANTIGRAVITY`, `CLAUDE_CODE`, `CURSOR_AGENT`, `CODEX_CLI`, `AIDER`, `WINDSURF_AGENT`, `OPENHANDS`, `TERM=dumb`
5. CI markers: `CI`, `GITHUB_ACTIONS`, `GITLAB_CI`, `BUILDKITE`, `CIRCLECI`
6. Default: `human`

## Zero-Hang Guarantees in Agent Mode

When Agent or CI mode is active:
- Exports `PAGER=cat`, `GIT_PAGER=cat`, `NO_COLOR=1`, `DEBIAN_FRONTEND=noninteractive`.
- Switches prompt to `agent-plain` (`dara:<dir>[<branch>]$ `) to eliminate decorative ANSI bloat and save LLM context tokens.
- Emits **OSC 133** semantic shell markers:
  - `\033]133;A\007` — Prompt start
  - `\033]133;B\007` — Command input start
  - `\033]133;C\007` — Command output start
  - `\033]133;D;<exit_code>\007` — Command finished with exit code

## Structured JSON Commands

### `dara context --json`
```json
{
  "cwd": "/path/to/repo",
  "cwd_short": "~/repo",
  "mode": "agent",
  "mode_reason": "env:ANTIGRAVITY",
  "theme": "obsidian",
  "policy": "safe-default",
  "collect_ms": 4,
  "git": {"is_repo": true, "branch": "main", "sha": "a1b2c3d", "dirty": false, "staged": 0, "modified": 0, "ahead": 0, "behind": 0},
  "runtimes": ["rust", "docker"],
  "cloud": {"aws_profile": "", "k8s_context": "", "gcp_project": "", "prod_warning": false, "prod_reason": ""}
}
```

### `dara run --json -- <command>`
Runs `<command>` under the active security guardrail policy, redacts leaked secrets from stdout/stderr, and records the structured block in SQLite:
```json
{
  "blocked": false,
  "exit_code": 0,
  "duration_ms": 5,
  "timed_out": false,
  "redacted": ["AWS_ACCESS_KEY"],
  "stdout": "PORT=3000 AWS=[REDACTED:AWS_ACCESS_KEY]\n",
  "stderr": ""
}
```

### `dara blocks --last 5 --json`
Returns the last N captured command blocks (`id`, `ts`, `cwd`, `command`, `exit_code`, `duration_ms`, `git_branch`, `mode`, `redacted_count`, `output_preview`).
