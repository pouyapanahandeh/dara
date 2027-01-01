# Dara Enterprise & Corporate Deployment Guide

This guide covers deploying **Dara** across corporate macOS and Linux developer workstations with central IT policy enforcement, OS-kernel module sandboxing, SIEM audit logging, and supply-chain verification.

---

## 1. MDM / IT Managed Policy Deployment

Deploy a **root-owned, read-only (`0644`, owned by `root:wheel` or `root:root`)** policy file via Jamf, Kandji, Intune, Puppet, or Ansible:

- **macOS**: `/Library/Application Support/Dara/policy.toml`
- **Linux**: `/etc/dara/policy.toml`

When a system policy file exists, **Dara ignores user attempts to override or weaken locked controls** via `~/.config/dara/config.toml` or environment variables (including `DARA_POLICY_PATH`, `DARA_CONFIG_DIR`, `XDG_CONFIG_HOME`, and `DARA_DATA_DIR`). If the system policy file exists but is unreadable, symlinked, non-root-owned, group/world-writable, or malformed TOML, Dara **fails closed** into strict locked mode rather than silently disabling policy.

### Example Corporate `policy.toml`

```toml
[policy]
org_name = "Acme Corp"
lock_agent_policy = "strict"           # Forces strict AI agent policy (cannot be downgraded)
forbid_permissive_mode = true          # Blocks permissive mode & forces secret/destructive guards on
allow_third_party_modules = false      # Only built-in + explicitly allowlisted modules may run
allowed_modules = ["git-smart", "runtime-detect", "cloud-guard"]
require_lockfile = true                # Fail closed if dara.lock is missing or SHA-256 mismatches
require_os_sandbox = true              # Fail closed if Linux Landlock+seccomp or macOS Seatbelt cannot apply
disable_web_playground = true          # Prevents launching web/server.py on corporate laptops
audit_log_enabled = true               # Enables hash-chained SIEM audit log
audit_log_path = ""                    # Optional custom path (default: ~/.local/share/dara/audit.jsonl)
audit_hmac_key_path = "/etc/dara/audit.key" # Optional keyed HMAC-SHA256 secret for tamper-proof chains
extra_denied_commands = ["nc ", "ncat ", "scp "]
extra_prod_patterns = ["corp-prod", "staging-eu", "prod-us"]
```

Verify active policy on any workstation:
```bash
dara policy show
dara doctor --json
```

---

## 2. OS-Kernel Module Sandboxing

Every non-builtin `script` or `compiled` prompt module runs inside an OS kernel sandbox before `execve()`:

| Platform | Kernel Mechanism | Enforced Restrictions |
| :--- | :--- | :--- |
| **Linux (>= 5.13)** | **Landlock LSM + seccomp-bpf + `PR_SET_NO_NEW_PRIVS` + `RLIMIT_*`** | Fails closed by default. Filesystem read restricted strictly to runtime libs + module dir + allowlisted `permissions.fs_read` (rejecting `$HOME` and ancestors); all writes denied (`EACCES` + `RLIMIT_FSIZE=0`); seccomp verifies `AUDIT_ARCH`, blocks `io_uring_setup` and `socketcall`, and blocks `AF_INET`/`AF_INET6`/`AF_PACKET`/`AF_UNIX` sockets when `network = false`. |
| **macOS** | **Apple Seatbelt SBPL (`sandbox_init`) + `RLIMIT_*`** | Fails closed by default. `(deny default)` profile with minimal Mach service allowlist (blocking clipboard IPC), scoped `file-read-metadata`, reads restricted to runtime libs + module dir + allowlisted `permissions.fs_read`, `(deny file-write*)`, and `(deny network*)` when `network = false`. |

Check active kernel sandbox status:
```bash
dara doctor --json
# Look for: "sandbox_backend": "landlock+seccomp" (or "seatbelt"), "sandbox_kernel_enforced": true
```

---

## 3. Tamper-Evident Audit Logging & SIEM Ingestion

When `audit_log_enabled = true`, Dara writes one JSON object per line to `audit.jsonl` (`0600`, `flock`-synchronized):

```json
{"seq":1,"ts":1767037200,"user":"alice","pid":4821,"mode":"agent","event":"guard_deny","rule":"catastrophic-delete","cwd":"/repo","summary":"rm -rf /","prev_hash":"0000...0000","hash":"8f4c..."}
```

- **Secret-Safe**: All summaries pass through Dara's secret redactor *before* hashing and writing.
- **Keyed Tamper Detection**: Every entry chains `prev_hash` into its hash. Configure `policy.audit_hmac_key_path` to switch from unkeyed SHA-256 to keyed **HMAC-SHA256**, preventing a user-level process from rewriting the file and recomputing hashes. Verify integrity locally or in periodic MDM compliance checks:
  ```bash
  dara audit verify --json
  dara audit tail --last 20 --json
  ```
- **SIEM Forwarding**: To detect log truncation as well, ship `audit.jsonl` in real time using Fluent Bit, Filebeat, Splunk Universal Forwarder, or Vector as standard NDJSON.

---

## 4. Supply-Chain & Binary Verification

Every tagged GitHub release publishes:
- `dara-<os>-<arch>.tar.gz` compiled with `-fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wformat-security` (+ PIE and full RELRO on Linux)
- `checksums.sha256`
- `sbom.spdx.json` (SPDX 2.3 Software Bill of Materials — zero third-party runtime dependencies beyond system `libsqlite3`)
- **GitHub SLSA Build Provenance Attestation**

Verify a release archive with GitHub CLI before internal mirroring:
```bash
gh attestation verify dara-darwin-arm64.tar.gz --repo pouyapanahandeh/dara
```
