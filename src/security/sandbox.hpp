#pragma once

#include <string>
#include <vector>

namespace dara {

struct SandboxPolicy {
    bool enabled = false;
    bool fail_closed = false;            // If true, child exits 126 when kernel sandbox cannot be applied
    bool allow_network = false;          // false -> kernel blocks AF_INET / AF_INET6 / network*
    bool forbid_file_writes = true;      // Always true for prompt modules
    std::string module_dir;              // Module's own directory (read + exec allowed)
    std::string cwd;                     // Current working directory (used to resolve relative fs_read)
    std::vector<std::string> fs_read;    // Declared readable paths from module.toml
    std::vector<std::string> exec_allow; // Declared executable binaries/paths
};

struct SandboxProbe {
    std::string backend;       // "landlock+seccomp", "seatbelt", "rlimit-only"
    bool kernel_enforced = false;
    bool nested_sandbox = false;
    std::string detail;
};

// Self-contained header — remove erroneous self-include
struct PreparedSandbox {
    bool enabled = false;
    bool fail_closed = false;
    bool allow_network = false;
    bool forbid_file_writes = true;
    std::string macos_sbpl;
    std::string module_dir;
    std::vector<std::string> read_paths;
};

// Pre-computes all strings & canonical paths in the parent BEFORE fork()
// so the forked child executes zero heap allocations (POSIX & ASan safe).
PreparedSandbox prepare_os_sandbox(const SandboxPolicy& policy);

// Async-signal-safe / zero-allocation child-side enforcement right before execve().
bool apply_prepared_os_sandbox(const PreparedSandbox& prepared);

// Probes active kernel sandboxing capability in a disposable child process (safe to call from `dara doctor`).
SandboxProbe probe_os_sandbox();

} // namespace dara
