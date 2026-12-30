#include "security/sandbox.hpp"
#include "common/util.hpp"

#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <sstream>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__APPLE__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#include <sandbox.h>
#pragma clang diagnostic pop
#elif defined(__linux__)
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#if __has_include(<linux/landlock.h>)
#define DARA_HAS_LANDLOCK 1
#include <linux/landlock.h>
#endif
#if __has_include(<linux/seccomp.h>) && __has_include(<linux/filter.h>) && __has_include(<linux/audit.h>)
#define DARA_HAS_SECCOMP 1
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#endif
#endif

namespace dara {

namespace {

std::vector<std::string> resolve_declared_read_paths(const SandboxPolicy& p) {
    std::vector<std::string> out;
    for (const auto& raw : p.fs_read) {
        if (raw.empty() || raw == "*" || raw == "/" || raw == "/*" ||
            raw == "~" || raw == "~/" || raw == "~/*" ||
            raw.find("..") != std::string::npos ||
            raw.find(".ssh") != std::string::npos ||
            raw.find(".aws") != std::string::npos) {
            continue;
        }
        std::string expanded = expand_home(raw);
        if (!expanded.empty() && expanded[0] != '/') {
            expanded = p.cwd.empty() ? expanded : (p.cwd + "/" + expanded);
        }
        // Strip trailing glob suffix like `/**` or `/*` to get the parent directory
        while (ends_with(expanded, "/*") || ends_with(expanded, "/**")) {
            auto sl = expanded.find_last_of('/');
            if (sl == std::string::npos || sl == 0) break;
            expanded = expanded.substr(0, sl);
        }
        try {
            std::string canon = std::filesystem::weakly_canonical(expanded).string();
            if (!canon.empty() && canon != "/") out.push_back(canon);
        } catch (...) {
        }
    }
    return out;
}

#if defined(__APPLE__)

std::string sbpl_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 4);
    for (char c : s) {
        if (c == '\\' || c == '"') out.push_back('\\');
        if (static_cast<unsigned char>(c) >= 0x20) out.push_back(c);
    }
    return out;
}

// Build strict deny-by-default Apple Seatbelt SBPL profile for a prompt module
std::string build_macos_sbpl(const SandboxPolicy& policy) {
    std::ostringstream o;
    o << "(version 1)\n"
      << "(deny default)\n"
      << "(allow process-fork)\n"
      << "(allow process-info*)\n"
      << "(allow signal (target self))\n"
      << "(allow sysctl-read)\n"
      << "(allow mach-lookup)\n"
      << "(allow file-read-metadata)\n"
      << "(allow file-map-executable)\n";

    // Minimal system runtime paths needed to execute python3, /bin/sh, or native C++ binary
    o << "(allow file-read*\n"
      << "  (literal \"/\")\n"
      << "  (literal \"/dev/null\")\n"
      << "  (literal \"/dev/urandom\")\n"
      << "  (literal \"/dev/random\")\n"
      << "  (subpath \"/usr/lib\")\n"
      << "  (subpath \"/usr/bin\")\n"
      << "  (subpath \"/usr/share\")\n"
      << "  (subpath \"/bin\")\n"
      << "  (subpath \"/System\")\n"
      << "  (subpath \"/Library/Frameworks\")\n"
      << "  (subpath \"/Library/Developer/CommandLineTools\")\n"
      << "  (subpath \"/Library/Apple\")\n"
      << "  (subpath \"/Library/Preferences\")\n"
      << "  (subpath \"/Applications/Xcode.app/Contents/Developer\")\n"
      << "  (subpath \"/private/var/db\")\n"
      << "  (subpath \"/opt/homebrew/Cellar\")\n"
      << "  (subpath \"/usr/local/Cellar\")\n";

    if (!policy.module_dir.empty()) {
        try {
            std::string mdir = std::filesystem::weakly_canonical(policy.module_dir).string();
            o << "  (subpath \"" << sbpl_escape(mdir) << "\")\n";
        } catch (...) {
            o << "  (subpath \"" << sbpl_escape(policy.module_dir) << "\")\n";
        }
    }

    for (const auto& p : resolve_declared_read_paths(policy)) {
        if (dir_exists(p)) {
            o << "  (subpath \"" << sbpl_escape(p) << "\")\n";
        } else {
            o << "  (literal \"" << sbpl_escape(p) << "\")\n";
        }
    }
    o << ")\n";

    // Restrict exec strictly to module directory + standard runtime interpreters
    o << "(allow process-exec\n"
      << "  (subpath \"/usr/bin\")\n"
      << "  (subpath \"/bin\")\n"
      << "  (subpath \"/System\")\n"
      << "  (subpath \"/Library/Developer/CommandLineTools\")\n"
      << "  (subpath \"/Applications/Xcode.app/Contents/Developer\")\n";
    if (!policy.module_dir.empty()) {
        try {
            std::string mdir = std::filesystem::weakly_canonical(policy.module_dir).string();
            o << "  (subpath \"" << sbpl_escape(mdir) << "\")\n";
        } catch (...) {
        }
    }
    for (const auto& ex : policy.exec_allow) {
        if (!ex.empty() && ex[0] == '/') {
            o << "  (literal \"" << sbpl_escape(ex) << "\")\n";
        }
    }
    o << ")\n";

    if (policy.allow_network) {
        o << "(allow network-outbound)\n";
    } else {
        o << "(deny network*)\n";
    }
    o << "(deny file-write*)\n";
    return o.str();
}

#elif defined(__linux__)

#ifdef DARA_HAS_LANDLOCK
static int ll_create_ruleset(const struct landlock_ruleset_attr* attr, size_t size, uint32_t flags) {
    return static_cast<int>(syscall(__NR_landlock_create_ruleset, attr, size, flags));
}

static int ll_add_rule(int ruleset_fd, enum landlock_rule_type type, const void* attr, uint32_t flags) {
    return static_cast<int>(syscall(__NR_landlock_add_rule, ruleset_fd, type, attr, flags));
}

static int ll_restrict_self(int ruleset_fd, uint32_t flags) {
    return static_cast<int>(syscall(__NR_landlock_restrict_self, ruleset_fd, flags));
}

static void ll_allow_path(int ruleset_fd, const std::string& path, bool allow_exec) {
    int fd = open(path.c_str(), O_PATH | O_CLOEXEC);
    if (fd < 0) return;
    struct stat st {};
    if (fstat(fd, &st) == 0) {
        struct landlock_path_beneath_attr attr {};
        attr.parent_fd = fd;
        uint64_t rights = LANDLOCK_ACCESS_FS_READ_FILE;
        if (S_ISDIR(st.st_mode)) {
            rights |= LANDLOCK_ACCESS_FS_READ_DIR;
        }
        if (allow_exec) {
            rights |= LANDLOCK_ACCESS_FS_EXECUTE;
        }
        attr.allowed_access = rights;
        (void)ll_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &attr, 0);
    }
    close(fd);
}

static bool apply_linux_landlock(const SandboxPolicy& policy) {
    int abi = ll_create_ruleset(nullptr, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 1) return false;

    uint64_t handled =
        LANDLOCK_ACCESS_FS_EXECUTE |
        LANDLOCK_ACCESS_FS_WRITE_FILE |
        LANDLOCK_ACCESS_FS_READ_FILE |
        LANDLOCK_ACCESS_FS_READ_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_FILE |
        LANDLOCK_ACCESS_FS_MAKE_CHAR |
        LANDLOCK_ACCESS_FS_MAKE_DIR |
        LANDLOCK_ACCESS_FS_MAKE_REG |
        LANDLOCK_ACCESS_FS_MAKE_SOCK |
        LANDLOCK_ACCESS_FS_MAKE_FIFO |
        LANDLOCK_ACCESS_FS_MAKE_BLOCK |
        LANDLOCK_ACCESS_FS_MAKE_SYM;

#ifdef LANDLOCK_ACCESS_FS_REFER
    if (abi >= 2) handled |= LANDLOCK_ACCESS_FS_REFER;
#endif
#ifdef LANDLOCK_ACCESS_FS_TRUNCATE
    if (abi >= 3) handled |= LANDLOCK_ACCESS_FS_TRUNCATE;
#endif

    struct landlock_ruleset_attr attr {};
    attr.handled_access_fs = handled;
    int ruleset_fd = ll_create_ruleset(&attr, sizeof(attr), 0);
    if (ruleset_fd < 0) return false;

    // Minimal read+exec runtime paths (shared libs, python3, sh, dynamic loader)
    static const char* RUNTIME_EXEC_PATHS[] = {
        "/usr", "/lib", "/lib64", "/bin", "/sbin",
        "/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d",
        "/etc/alternatives", "/etc/python3", "/etc/python3.10", "/etc/python3.11", "/etc/python3.12", "/etc/python3.13",
        "/dev/null", "/dev/urandom", "/dev/random", "/proc/self"
    };
    for (const char* rp : RUNTIME_EXEC_PATHS) {
        ll_allow_path(ruleset_fd, rp, true);
    }

    if (!policy.module_dir.empty()) {
        ll_allow_path(ruleset_fd, policy.module_dir, true);
    }

    // Explicitly declared read-only paths from module.toml (no write, no exec!)
    for (const auto& p : resolve_declared_read_paths(policy)) {
        ll_allow_path(ruleset_fd, p, false);
    }

    bool ok = (ll_restrict_self(ruleset_fd, 0) == 0);
    close(ruleset_fd);
    return ok;
}
#endif

#ifdef DARA_HAS_SECCOMP
static bool apply_linux_seccomp_no_network() {
    // Block AF_INET (2), AF_INET6 (10), AF_PACKET (17) in socket() syscall with EACCES
    uint32_t nr_offset = static_cast<uint32_t>(offsetof(struct seccomp_data, nr));
    uint32_t arg0_offset = static_cast<uint32_t>(offsetof(struct seccomp_data, args[0]));
    uint32_t deny_eacces = SECCOMP_RET_ERRNO | (EACCES & SECCOMP_RET_DATA);

    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, nr_offset),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(__NR_socket), 0, 5),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, arg0_offset),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET6, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_PACKET, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, deny_eacces),
    };

    struct sock_fprog prog {};
    prog.len = static_cast<unsigned short>(sizeof(filter) / sizeof(filter[0]));
    prog.filter = filter;

    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0;
}
#endif

#endif

} // namespace

bool apply_child_os_sandbox(const SandboxPolicy& policy) {
    if (!policy.enabled) return true;

    // Baseline POSIX resource limits on every OS
    if (policy.forbid_file_writes) {
        struct rlimit fsz {0, 0};
        (void)setrlimit(RLIMIT_FSIZE, &fsz);
    }
    struct rlimit core_lim {0, 0};
    (void)setrlimit(RLIMIT_CORE, &core_lim);

#if defined(__APPLE__)
    std::string sbpl = build_macos_sbpl(policy);
    char* errbuf = nullptr;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    int rc = sandbox_init(sbpl.c_str(), 0, &errbuf);
    if (errbuf) sandbox_free_error(errbuf);
#pragma clang diagnostic pop
    if (rc == 0) return true;

    // If Dara itself runs inside an outer Seatbelt sandbox (IDE/container), nested sandbox_init returns EPERM.
    // Fail closed when corporate policy sets `require_os_sandbox = true` unless already sandboxed cleanly.
    return !policy.fail_closed;

#elif defined(__linux__)
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return !policy.fail_closed;
    }
    bool ll_ok = false;
    bool sc_ok = true;
#ifdef DARA_HAS_LANDLOCK
    ll_ok = apply_linux_landlock(policy);
#endif
    if (!policy.allow_network) {
#ifdef DARA_HAS_SECCOMP
        sc_ok = apply_linux_seccomp_no_network();
#else
        sc_ok = false;
#endif
    }
    if (ll_ok && sc_ok) return true;
    return !policy.fail_closed;
#else
    return !policy.fail_closed;
#endif
}

SandboxProbe probe_os_sandbox() {
    SandboxProbe p;
#if defined(__APPLE__)
    p.backend = "seatbelt";
#elif defined(__linux__)
    p.backend = "landlock+seccomp";
#else
    p.backend = "rlimit-only";
    p.detail = "unsupported OS";
    return p;
#endif

    pid_t pid = fork();
    if (pid < 0) {
        p.detail = "fork failed";
        return p;
    }
    if (pid == 0) {
        SandboxPolicy sp;
        sp.enabled = true;
        sp.fail_closed = true;
        sp.allow_network = false;
        sp.forbid_file_writes = true;
#if defined(__APPLE__)
        std::string sbpl = build_macos_sbpl(sp);
        char* errbuf = nullptr;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        int rc = sandbox_init(sbpl.c_str(), 0, &errbuf);
        bool already_sb = (errbuf && std::strstr(errbuf, "Operation not permitted") != nullptr);
        if (errbuf) sandbox_free_error(errbuf);
#pragma clang diagnostic pop
        if (rc == 0) _exit(0);
        _exit(already_sb ? 2 : 1);
#elif defined(__linux__)
        bool ok = apply_child_os_sandbox(sp);
        _exit(ok ? 0 : 1);
#else
        _exit(1);
#endif
    }

    int st = 0;
    if (waitpid(pid, &st, 0) == pid && WIFEXITED(st)) {
        int code = WEXITSTATUS(st);
        if (code == 0) {
            p.kernel_enforced = true;
            p.detail = "kernel sandbox active";
        } else if (code == 2) {
            p.kernel_enforced = false;
            p.nested_sandbox = true;
            p.detail = "outer Seatbelt sandbox already active (nested sandbox_init disallowed by macOS)";
        } else {
            p.kernel_enforced = false;
            p.detail = "kernel sandbox unavailable in current environment";
        }
    }
    return p;
}

} // namespace dara
