#pragma once

#include "core/policy.hpp"

#include <string>
#include <vector>

namespace dara {

enum class SessionMode {
    Human,
    Agent,
    Ci,
    Hybrid
};

std::string mode_to_string(SessionMode m);
SessionMode detect_mode(const std::string& config_mode, const std::string& cli_override = "", std::string* reason = nullptr);
bool is_agent_env_latched();

struct Config {
    std::string mode = "auto";              // auto | human | agent | ci | hybrid
    std::string theme = "obsidian";         // obsidian | minimal | cyber | paper | agent-plain | custom
    std::string nerd_fonts = "auto";        // auto | true | false
    bool transient_prompt = true;

    std::vector<std::string> prompt_left = {"dir", "git", "runtime", "cloud"};
    std::vector<std::string> prompt_right = {"duration", "time"};
    bool prompt_newline = true;
    int segment_timeout_ms = 50;

    // Agent mode settings
    bool agent_osc133 = true;
    bool agent_disable_pagers = true;
    bool agent_redact_secrets = true;
    std::string agent_policy_profile = "safe-default"; // safe-default | strict | permissive

    // Security settings
    bool security_block_secret_in_history = true;
    bool security_confirm_destructive = true;
    bool security_prod_context_banner = true;
    bool security_allow_unsandboxed_modules = false; // DARA-21: OS sandbox fails closed by default

    // Audit logging (can be enabled by user config or locked on by corporate ManagedPolicy)
    bool audit_log_enabled = false;
    std::string audit_log_path;
    std::string audit_hmac_key_path;

    // Modules
    std::vector<std::string> enabled_modules = {"git-smart", "runtime-detect", "cloud-guard"};

    // Corporate MDM/IT Managed Policy (always overrides user config)
    ManagedPolicy policy;

    std::string config_path;
};

Config load_config(const std::string& explicit_path = "");
std::string default_config_toml();
bool use_ascii_icons(const Config& cfg, SessionMode mode);

} // namespace dara
