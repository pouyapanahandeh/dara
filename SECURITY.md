# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` / `main` | Yes |

## Reporting a Vulnerability

Please **do not** open public GitHub issues for suspected security vulnerabilities.

1. Use GitHub's private **Security Advisories** feature on `pouyapanahandeh/dara` (*Security → Advisories → Report a vulnerability*).
2. Include reproduction details, platform/OS (`uname -a`), Dara version (`dara --version`), and `dara doctor --json` output (redacting any private paths).
3. We aim to acknowledge reports within 48 hours and provide a fix or mitigation plan promptly.

## Security Model & Explicit Boundaries

Dara is engineered with **layered defense in depth** for corporate engineering teams and AI coding agents:

1. **Kernel-Enforced Module Sandboxing**:
   - **Linux**: Landlock LSM (`fs_read` allowlist + zero write) + seccomp-bpf (`AF_INET`/`AF_INET6`/`AF_PACKET` blocked when `network = false`) + `PR_SET_NO_NEW_PRIVS` + `RLIMIT_FSIZE=0` + `RLIMIT_CORE=0`.
   - **macOS**: Deny-by-default Apple Seatbelt SBPL (`sandbox_init`) restricting reads to declared `permissions.fs_read` + runtime libs, denying `file-write*`, and denying `network*` when `network = false`.
   - Organizations can enforce fail-closed sandboxing via `require_os_sandbox = true` in managed policy.
2. **Corporate MDM / IT Managed Policy**:
   - Root-owned `/Library/Application Support/Dara/policy.toml` (macOS) or `/etc/dara/policy.toml` (Linux) overrides user `config.toml` and environment variables.
3. **Tamper-Evident Audit Logging**:
   - Append-only `0600` JSONL log (`audit.jsonl`) with per-entry SHA-256 hash chaining verified via `dara audit verify`, with automatic secret redaction prior to logging.
4. **Build & Supply-Chain Integrity**:
   - Zero third-party runtime dependencies (links only system `libsqlite3` + POSIX libc).
   - Compiled with `-fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wformat-security` (plus PIE + full RELRO on Linux).
   - Every commit is tested under **AddressSanitizer + UndefinedBehaviorSanitizer (`ASan + UBSan`)** in CI.
   - Tagged releases include SHA-256 checksums, an SPDX 2.3 SBOM, and GitHub SLSA Build Provenance attestations (`gh attestation verify`).

### What Dara Does *Not* Replace

- **Interactive Command Guardrails (`dara guard`)** protect against human mistakes, prompt-injected AI agent commands, and common destructive patterns, but userland shell text inspection is **not** a kernel containment boundary for arbitrary scripts or compiled executables run by an untrusted agent. Pair Dara's Agent Mode with OS containers/VMs or kernel sandboxes when running untrusted autonomous code.
- **Pattern-Based Secret Redaction** covers major provider formats, quoted/unquoted env vars, JSON secrets, JWTs, Bearer tokens, URL basic auth, and PEM private keys, but cannot guarantee 100% recall on custom internal token formats.

See [docs/SECURITY.md](docs/SECURITY.md) and [docs/ENTERPRISE.md](docs/ENTERPRISE.md) for detailed architecture and deployment documentation.
