#include "common/util.hpp"
#include "security/sandbox.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fstream>
#include <iomanip>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <sstream>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

namespace dara {

std::string trim(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) start++;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) end--;
    return s.substr(start, end - start);
}

std::string to_lower(const std::string& s) {
    std::string out = s;
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

std::vector<std::string> split(const std::string& s, char delim) {
    std::vector<std::string> out;
    std::stringstream ss(s);
    std::string item;
    while (std::getline(ss, item, delim)) {
        out.push_back(item);
    }
    return out;
}

bool starts_with(const std::string& s, const std::string& prefix) {
    return s.size() >= prefix.size() && s.compare(0, prefix.size(), prefix) == 0;
}

bool ends_with(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() &&
           s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

std::string replace_all(std::string s, const std::string& from, const std::string& to) {
    if (from.empty()) return s;
    size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
    }
    return s;
}

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

std::string strip_ansi(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        if (s[i] == '\033') {
            if (i + 1 < s.size() && s[i + 1] == '[') {
                i += 2;
                while (i < s.size() && !(s[i] >= '@' && s[i] <= '~')) i++;
                if (i < s.size()) i++;
                continue;
            } else if (i + 1 < s.size() && s[i + 1] == ']') {
                i += 2;
                while (i < s.size() && s[i] != '\007') {
                    if (s[i] == '\033' && i + 1 < s.size() && s[i + 1] == '\\') {
                        i += 2;
                        break;
                    }
                    i++;
                }
                if (i < s.size() && s[i] == '\007') i++;
                continue;
            }
        }
        out.push_back(s[i++]);
    }
    return out;
}

// DARA-03: Strip all C0/DEL/C1 control characters so dynamic strings can never
// inject terminal ANSI/OSC escapes, clipboard writes, or spoofed OSC 133 frames.
std::string sanitize_terminal_text(const std::string& s) {
    std::string stripped = strip_ansi(s);
    std::string out;
    out.reserve(stripped.size());
    for (size_t i = 0; i < stripped.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(stripped[i]);
        if (c < 0x20 || c == 0x7F) continue;
        // Filter raw UTF-8 C1 control block U+0080..U+009F (0xC2 0x80..0x9F)
        if (c == 0xC2 && i + 1 < stripped.size()) {
            unsigned char nxt = static_cast<unsigned char>(stripped[i + 1]);
            if (nxt >= 0x80 && nxt <= 0x9F) {
                i++;
                continue;
            }
        }
        out.push_back(static_cast<char>(c));
    }
    return out;
}

// DARA-04 / DARA-10: Strict identifier validation preventing path traversal & TOML injection
bool is_safe_identifier(const std::string& s) {
    if (s.empty() || s.size() > 64) return false;
    for (unsigned char c : s) {
        if (!(std::isalnum(c) || c == '-' || c == '_')) return false;
    }
    return true;
}

std::string get_env_str(const std::string& key, const std::string& def) {
    const char* v = std::getenv(key.c_str());
    return v ? std::string(v) : def;
}

bool has_env(const std::string& key) {
    const char* v = std::getenv(key.c_str());
    return v != nullptr && v[0] != '\0';
}

namespace {
bool g_system_managed_locked = false;
} // namespace

void set_system_managed_lock(bool locked) {
    g_system_managed_locked = locked;
}

bool is_system_managed_locked() {
    return g_system_managed_locked;
}

bool is_root_owned_immutable_path(const std::string& path) {
    struct stat st {};
    if (lstat(path.c_str(), &st) != 0) return false;
    if (S_ISLNK(st.st_mode)) return false;
    if (st.st_uid != 0) return false;
    if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) return false;
    return true;
}

std::string real_home_dir() {
    struct passwd* pw = getpwuid(getuid());
    if (pw && pw->pw_dir && pw->pw_dir[0] != '\0') {
        return std::string(pw->pw_dir);
    }
    return home_dir();
}

std::string home_dir() {
    if (g_system_managed_locked) {
        struct passwd* pw = getpwuid(getuid());
        if (pw && pw->pw_dir && pw->pw_dir[0] != '\0') return std::string(pw->pw_dir);
    }
    std::string h = get_env_str("HOME");
    if (!h.empty()) return h;
    return "/tmp";
}

std::string expand_home(const std::string& path) {
    if (path == "~") return home_dir();
    if (starts_with(path, "~/")) return home_dir() + path.substr(1);
    return path;
}

std::string contract_home(const std::string& path) {
    std::string h = home_dir();
    if (!h.empty() && path == h) return "~";
    if (!h.empty() && starts_with(path, h + "/")) return "~" + path.substr(h.size());
    return path;
}

std::string config_dir() {
    if (!g_system_managed_locked) {
        std::string override_dir = get_env_str("DARA_CONFIG_DIR");
        if (!override_dir.empty()) return expand_home(override_dir);
        std::string xdg = get_env_str("XDG_CONFIG_HOME");
        if (!xdg.empty()) return xdg + "/dara";
    }
    return home_dir() + "/.config/dara";
}

std::string data_dir() {
    if (!g_system_managed_locked) {
        std::string override_dir = get_env_str("DARA_DATA_DIR");
        if (!override_dir.empty()) return expand_home(override_dir);
        std::string xdg = get_env_str("XDG_DATA_HOME");
        if (!xdg.empty()) return xdg + "/dara";
    }
    return home_dir() + "/.local/share/dara";
}

std::string cache_dir() {
    if (!g_system_managed_locked) {
        std::string override_dir = get_env_str("DARA_CACHE_DIR");
        if (!override_dir.empty()) return expand_home(override_dir);
        std::string xdg = get_env_str("XDG_CACHE_HOME");
        if (!xdg.empty()) return xdg + "/dara";
    }
    return home_dir() + "/.cache/dara";
}

std::string binary_path() {
    char buf[4096];
    std::string full;
#ifdef __APPLE__
    uint32_t size = sizeof(buf);
    if (_NSGetExecutablePath(buf, &size) == 0) {
        char realbuf[4096];
        if (realpath(buf, realbuf)) full = realbuf;
        else full = buf;
    }
#else
    ssize_t len = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (len > 0) {
        buf[len] = '\0';
        char realbuf[4096];
        if (realpath(buf, realbuf)) full = realbuf;
        else full = buf;
    }
#endif
    return full;
}

std::string binary_dir() {
    std::string full = binary_path();
    auto pos = full.find_last_of('/');
    return pos == std::string::npos ? "." : full.substr(0, pos);
}

bool file_exists(const std::string& path) {
    struct stat st {};
    return stat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode);
}

bool dir_exists(const std::string& path) {
    struct stat st {};
    return stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

bool ensure_dir(const std::string& path) {
    if (path.empty()) return false;
    if (dir_exists(path)) return true;
    size_t pos = 0;
    std::string cur;
    if (path[0] == '/') {
        cur = "/";
        pos = 1;
    }
    while (pos <= path.size()) {
        size_t next = path.find('/', pos);
        std::string part = (next == std::string::npos) ? path.substr(pos) : path.substr(pos, next - pos);
        if (!part.empty()) {
            if (!cur.empty() && cur.back() != '/') cur += '/';
            cur += part;
            if (!dir_exists(cur)) {
                if (mkdir(cur.c_str(), 0700) != 0 && errno != EEXIST) return false;
            }
        }
        if (next == std::string::npos) break;
        pos = next + 1;
    }
    return dir_exists(path);
}

std::optional<std::string> read_file_text(const std::string& path) {
    std::ifstream in(path, std::ios::in | std::ios::binary);
    if (!in) return std::nullopt;
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// DARA-08: Create files with strict 0600 permissions regardless of ambient umask
bool write_file_text(const std::string& path, const std::string& content) {
    auto slash = path.find_last_of('/');
    if (slash != std::string::npos) {
        ensure_dir(path.substr(0, slash));
    }
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return false;
    (void)fchmod(fd, 0600);
    size_t total = 0;
    while (total < content.size()) {
        ssize_t n = write(fd, content.data() + total, content.size() - total);
        if (n <= 0) {
            close(fd);
            return false;
        }
        total += static_cast<size_t>(n);
    }
    return close(fd) == 0;
}

std::vector<std::string> list_dir_entries(const std::string& path) {
    std::vector<std::string> out;
    DIR* d = opendir(path.c_str());
    if (!d) return out;
    while (struct dirent* ent = readdir(d)) {
        std::string name = ent->d_name;
        if (name == "." || name == "..") continue;
        out.push_back(name);
    }
    closedir(d);
    std::sort(out.begin(), out.end());
    return out;
}

int64_t now_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

int64_t now_unix_sec() {
    return static_cast<int64_t>(std::time(nullptr));
}

std::string format_time_hhmm() {
    std::time_t t = std::time(nullptr);
    std::tm tm_val {};
    localtime_r(&t, &tm_val);
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%02d:%02d", tm_val.tm_hour, tm_val.tm_min);
    return buf;
}

std::string format_duration_ms(int64_t ms) {
    if (ms < 0) return "";
    if (ms < 1000) return std::to_string(ms) + "ms";
    double sec = static_cast<double>(ms) / 1000.0;
    char buf[32];
    if (sec < 60.0) {
        std::snprintf(buf, sizeof(buf), "%.1fs", sec);
        return buf;
    }
    int mins = static_cast<int>(sec) / 60;
    int rem = static_cast<int>(sec) % 60;
    std::snprintf(buf, sizeof(buf), "%dm%02ds", mins, rem);
    return buf;
}

// Pure C++20 SHA-256 implementation (FIPS 180-4)
namespace {
constexpr std::array<uint32_t, 64> K = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};
inline uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }
} // namespace

std::string sha256_hex(const std::string& data) {
    std::vector<uint8_t> msg(data.begin(), data.end());
    uint64_t bit_len = static_cast<uint64_t>(msg.size()) * 8ULL;
    msg.push_back(0x80);
    while ((msg.size() % 64) != 56) msg.push_back(0x00);
    for (int i = 7; i >= 0; --i) msg.push_back(static_cast<uint8_t>((bit_len >> (i * 8)) & 0xff));

    uint32_t h[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };

    for (size_t offset = 0; offset < msg.size(); offset += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(msg[offset + i * 4]) << 24) |
                   (static_cast<uint32_t>(msg[offset + i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(msg[offset + i * 4 + 2]) << 8) |
                   (static_cast<uint32_t>(msg[offset + i * 4 + 3]));
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (int i = 0; i < 8; ++i) oss << std::setw(8) << h[i];
    return oss.str();
}

static std::string hex_to_raw_bytes(const std::string& hex) {
    std::string out;
    out.reserve(hex.size() / 2);
    auto nib = [](char c) -> unsigned char {
        if (c >= '0' && c <= '9') return static_cast<unsigned char>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<unsigned char>(10 + c - 'a');
        if (c >= 'A' && c <= 'F') return static_cast<unsigned char>(10 + c - 'A');
        return 0;
    };
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        out.push_back(static_cast<char>((nib(hex[i]) << 4) | nib(hex[i + 1])));
    }
    return out;
}

// DARA-23: Pure C++20 RFC 2104 HMAC-SHA256 (zero external OpenSSL dependency)
std::string hmac_sha256_hex(const std::string& key, const std::string& data) {
    constexpr size_t BLOCK_SIZE = 64;
    std::string k = key;
    if (k.size() > BLOCK_SIZE) {
        k = hex_to_raw_bytes(sha256_hex(k));
    }
    if (k.size() < BLOCK_SIZE) {
        k.append(BLOCK_SIZE - k.size(), '\0');
    }
    std::string ipad(BLOCK_SIZE, '\0');
    std::string opad(BLOCK_SIZE, '\0');
    for (size_t i = 0; i < BLOCK_SIZE; ++i) {
        ipad[i] = static_cast<char>(static_cast<unsigned char>(k[i]) ^ 0x36u);
        opad[i] = static_cast<char>(static_cast<unsigned char>(k[i]) ^ 0x5cu);
    }
    std::string inner_raw = hex_to_raw_bytes(sha256_hex(ipad + data));
    return sha256_hex(opad + inner_raw);
}

std::optional<std::string> sha256_file(const std::string& path) {
    auto txt = read_file_text(path);
    if (!txt) return std::nullopt;
    return sha256_hex(*txt);
}

ExecResult exec_capture(
    const std::vector<std::string>& argv,
    int timeout_ms,
    const std::string& stdin_data,
    const std::optional<std::vector<std::string>>& env_override,
    bool forbid_file_writes,
    const SandboxPolicy* sandbox_policy
) {
    ExecResult res;
    if (argv.empty()) return res;
    int64_t start = now_ms();

    int in_pipe[2] = {-1, -1};
    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    if (pipe(in_pipe) != 0 || pipe(out_pipe) != 0 || pipe(err_pipe) != 0) {
        return res;
    }

    // Pre-compute argv, envp, candidate exec paths, and OS sandbox BEFORE fork()
    // so the forked child performs ZERO heap allocations (POSIX & ASan safe).
    PreparedSandbox prep_sb;
    if (sandbox_policy && sandbox_policy->enabled) {
        prep_sb = prepare_os_sandbox(*sandbox_policy);
    }

    std::vector<char*> cargs;
    cargs.reserve(argv.size() + 1);
    for (const auto& a : argv) cargs.push_back(const_cast<char*>(a.c_str()));
    cargs.push_back(nullptr);

    std::vector<char*> cenv;
    std::vector<std::string> exec_candidates;
    if (env_override.has_value()) {
        cenv.reserve(env_override->size() + 1);
        for (const auto& e : *env_override) cenv.push_back(const_cast<char*>(e.c_str()));
        cenv.push_back(nullptr);

        if (argv[0].find('/') != std::string::npos) {
            exec_candidates.push_back(argv[0]);
        } else {
            std::string path_env = "/usr/bin:/bin:/usr/local/bin";
            for (const auto& e : *env_override) {
                if (starts_with(e, "PATH=")) { path_env = e.substr(5); break; }
            }
            for (const auto& dir : split(path_env, ':')) {
                exec_candidates.push_back(dir + "/" + argv[0]);
            }
        }
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(in_pipe[0]); close(in_pipe[1]);
        close(out_pipe[0]); close(out_pipe[1]);
        close(err_pipe[0]); close(err_pipe[1]);
        return res;
    }

    if (pid == 0) {
        setpgid(0, 0);
        if (prep_sb.enabled) {
            if (!apply_prepared_os_sandbox(prep_sb)) {
                _exit(126);
            }
        } else if (forbid_file_writes) {
            struct rlimit rl {0, 0};
            (void)setrlimit(RLIMIT_FSIZE, &rl);
        }
        dup2(in_pipe[0], STDIN_FILENO);
        dup2(out_pipe[1], STDOUT_FILENO);
        dup2(err_pipe[1], STDERR_FILENO);
        close(in_pipe[0]); close(in_pipe[1]);
        close(out_pipe[0]); close(out_pipe[1]);
        close(err_pipe[0]); close(err_pipe[1]);

        if (env_override.has_value()) {
            for (size_t i = 0; i < exec_candidates.size(); ++i) {
                execve(exec_candidates[i].c_str(), cargs.data(), cenv.data());
            }
        } else {
            execvp(cargs[0], cargs.data());
        }
        _exit(127);
    }

    close(in_pipe[0]);
    close(out_pipe[1]);
    close(err_pipe[1]);

    if (!stdin_data.empty()) {
        size_t written = 0;
        while (written < stdin_data.size()) {
            ssize_t n = write(in_pipe[1], stdin_data.data() + written, stdin_data.size() - written);
            if (n <= 0) break;
            written += static_cast<size_t>(n);
        }
    }
    close(in_pipe[1]);

    fcntl(out_pipe[0], F_SETFL, O_NONBLOCK);
    fcntl(err_pipe[0], F_SETFL, O_NONBLOCK);

    bool out_open = true;
    bool err_open = true;
    char buf[4096];
    constexpr size_t MAX_CAPTURE = 256 * 1024;

    while (out_open || err_open) {
        int64_t elapsed = now_ms() - start;
        int remain = (timeout_ms > 0) ? static_cast<int>(timeout_ms - elapsed) : 1000;
        if (timeout_ms > 0 && remain <= 0) {
            res.timed_out = true;
            kill(-pid, SIGKILL);
            kill(pid, SIGKILL);
            break;
        }
        struct pollfd fds[2];
        int nfds = 0;
        if (out_open) fds[nfds++] = {out_pipe[0], POLLIN, 0};
        if (err_open) fds[nfds++] = {err_pipe[0], POLLIN, 0};

        int pr = poll(fds, nfds, std::min(remain, 50));
        if (pr > 0) {
            for (int i = 0; i < nfds; ++i) {
                if (fds[i].revents & (POLLIN | POLLHUP | POLLERR)) {
                    ssize_t n = read(fds[i].fd, buf, sizeof(buf));
                    if (n > 0) {
                        std::string& dst = (fds[i].fd == out_pipe[0]) ? res.stdout_str : res.stderr_str;
                        if (dst.size() < MAX_CAPTURE) {
                            dst.append(buf, static_cast<size_t>(n));
                        }
                    } else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
                        if (fds[i].fd == out_pipe[0]) out_open = false;
                        else err_open = false;
                    }
                }
            }
        }
    }

    close(out_pipe[0]);
    close(err_pipe[0]);

    int status = 0;
    waitpid(pid, &status, 0);
    if (res.timed_out) {
        res.exit_code = 124;
    } else if (WIFEXITED(status)) {
        res.exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        res.exit_code = 128 + WTERMSIG(status);
    }
    res.duration_ms = now_ms() - start;
    return res;
}

} // namespace dara
