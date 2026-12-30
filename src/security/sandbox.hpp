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

// Called inside the forked child process right before execve().
// Returns true if kernel sandbox was applied (or if fail_closed is false and nested/unavailable).
// Returns false if fail_closed is true and kernel sandbox could not be enforced.
bool apply_child_os_sandbox(const SandboxPolicy& policy);

// Probes active kernel sandboxing capability in a disposable child process (safe to call from `dara doctor`).
SandboxProbe probe_os_sandbox();

} // namespace dara
