#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace dara {

struct SandboxPolicy;

std::string trim(const std::string& s);
std::string to_lower(const std::string& s);
std::vector<std::string> split(const std::string& s, char delim);
bool starts_with(const std::string& s, const std::string& prefix);
bool ends_with(const std::string& s, const std::string& suffix);
std::string replace_all(std::string s, const std::string& from, const std::string& to);

std::string json_escape(const std::string& s);
std::string strip_ansi(const std::string& s);
std::string sanitize_terminal_text(const std::string& s);
bool is_safe_identifier(const std::string& s);
std::string expand_home(const std::string& path);
std::string contract_home(const std::string& path);

std::string get_env_str(const std::string& key, const std::string& def = "");
bool has_env(const std::string& key);

std::string home_dir();
std::string real_home_dir();
std::string config_dir();
std::string data_dir();
std::string cache_dir();
std::string binary_path();
std::string binary_dir();
void set_system_managed_lock(bool locked);
bool is_system_managed_locked();
bool is_root_owned_immutable_path(const std::string& path);

bool file_exists(const std::string& path);
bool dir_exists(const std::string& path);
bool ensure_dir(const std::string& path);
std::optional<std::string> read_file_text(const std::string& path);
bool write_file_text(const std::string& path, const std::string& content);
std::vector<std::string> list_dir_entries(const std::string& path);

int64_t now_ms();
int64_t now_unix_sec();
std::string format_time_hhmm();
std::string format_duration_ms(int64_t ms);

// Pure C++ SHA-256 & HMAC-SHA256 (zero external OpenSSL dependency)
std::string sha256_hex(const std::string& data);
std::string hmac_sha256_hex(const std::string& key, const std::string& data);
std::optional<std::string> sha256_file(const std::string& path);

// Fast bounded command execution with hard timeout (ms) and optional scrubbed env
struct ExecResult {
    int exit_code = -1;
    std::string stdout_str;
    std::string stderr_str;
    int64_t duration_ms = 0;
    bool timed_out = false;
};

ExecResult exec_capture(
    const std::vector<std::string>& argv,
    int timeout_ms = 50,
    const std::string& stdin_data = "",
    const std::optional<std::vector<std::string>>& env_override = std::nullopt,
    bool forbid_file_writes = false,
    const SandboxPolicy* sandbox_policy = nullptr
);

} // namespace dara
