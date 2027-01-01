#include "core/config.hpp"
#include "common/toml.hpp"
#include "common/util.hpp"

#include <unistd.h>

namespace dara {

std::string mode_to_string(SessionMode m) {
    switch (m) {
        case SessionMode::Human: return "human";
        case SessionMode::Agent: return "agent";
        case SessionMode::Ci: return "ci";
        case SessionMode::Hybrid: return "hybrid";
    }
    return "human";
}

struct StartupLatch {
    bool latched = false;
    SessionMode mode = SessionMode::Human;
    std::string reason;
};

static StartupLatch check_startup_agent_or_ci_env() {
    static const char* AGENT_VARS[] = {
        "ANTIGRAVITY", "ANTIGRAVITY_AGENT", "CLAUDE_CODE", "CLAUDECODE",
        "CURSOR_AGENT", "CODEX_CLI", "AIDER", "WINDSURF_AGENT",
        "OPENHANDS", "AGENT_MODE", "AI_AGENT"
    };
    for (const char* var : AGENT_VARS) {
        if (has_env(var)) return {true, SessionMode::Agent, std::string("env:") + var};
    }
    static const char* CI_VARS[] = {
        "CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "CIRCLECI"
    };
    for (const char* var : CI_VARS) {
        if (has_env(var)) return {true, SessionMode::Ci, std::string("env:") + var};
    }
    return {};
}

// DARA-06 / DARA-15: Snapshot parent environment at process startup so neither
// DARA_MODE=human, --mode human, config.toml, nor built-in `unset` can downgrade agent/CI sessions.
static const StartupLatch kStartupLatch = check_startup_agent_or_ci_env();

bool is_agent_env_latched() {
    return kStartupLatch.latched;
}

static bool parse_explicit_mode(const std::string& raw, SessionMode& out) {
    std::string v = to_lower(trim(raw));
    if (v == "human") { out = SessionMode::Human; return true; }
    if (v == "agent") { out = SessionMode::Agent; return true; }
    if (v == "ci") { out = SessionMode::Ci; return true; }
    if (v == "hybrid") { out = SessionMode::Hybrid; return true; }
    return false;
}

SessionMode detect_mode(const std::string& config_mode, const std::string& cli_override, std::string* reason) {
    SessionMode m = SessionMode::Human;

    // DARA-15: Enforce irreversible startup agent/CI latch BEFORE checking DARA_MODE, --mode, or config.toml
    if (kStartupLatch.latched) {
        if (!cli_override.empty() && parse_explicit_mode(cli_override, m) &&
            (m == SessionMode::Agent || m == SessionMode::Ci)) {
            if (reason) *reason = "cli-flag";
            return m;
        }
        if (reason) *reason = kStartupLatch.reason;
        return kStartupLatch.mode;
    }

    if (!cli_override.empty() && parse_explicit_mode(cli_override, m)) {
        if (reason) *reason = "cli-flag";
        return m;
    }
    std::string env_mode = get_env_str("DARA_MODE");
    if (!env_mode.empty() && env_mode != "auto" && parse_explicit_mode(env_mode, m)) {
        if (reason) *reason = "DARA_MODE=" + env_mode;
        return m;
    }
    if (!config_mode.empty() && config_mode != "auto" && parse_explicit_mode(config_mode, m)) {
        if (reason) *reason = "config.toml";
        return m;
    }

    // Known AI coding agent environment markers
    static const char* AGENT_VARS[] = {
        "ANTIGRAVITY", "ANTIGRAVITY_AGENT", "CLAUDE_CODE", "CLAUDECODE",
        "CURSOR_AGENT", "CODEX_CLI", "AIDER", "WINDSURF_AGENT",
        "OPENHANDS", "AGENT_MODE", "AI_AGENT"
    };
    for (const char* var : AGENT_VARS) {
        if (has_env(var)) {
            if (reason) *reason = std::string("env:") + var;
            return SessionMode::Agent;
        }
    }

    // CI harnesses (check before TERM=dumb since CI runners often set TERM=dumb)
    static const char* CI_VARS[] = {
        "CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "CIRCLECI"
    };
    for (const char* var : CI_VARS) {
        if (has_env(var)) {
            if (reason) *reason = std::string("env:") + var;
            return SessionMode::Ci;
        }
    }

    std::string term = to_lower(get_env_str("TERM"));
    if (term == "dumb") {
        if (reason) *reason = "TERM=dumb";
        return SessionMode::Agent;
    }

    if (reason) *reason = isatty(STDOUT_FILENO) ? "interactive-tty" : "default";
    return SessionMode::Human;
}

Config load_config(const std::string& explicit_path) {
    Config cfg;

    // Load corporate ManagedPolicy FIRST so a root-owned system policy locks config_dir()/data_dir()
    // before reading user config.toml (DARA-15 / DARA-24)
    cfg.policy = load_managed_policy();
    if (cfg.policy.loaded && cfg.policy.system_managed) {
        set_system_managed_lock(true);
    }

    cfg.config_path = explicit_path.empty() ? (config_dir() + "/config.toml") : expand_home(explicit_path);

    TomlDoc doc;
    if (doc.load_file(cfg.config_path)) {
        cfg.mode = doc.get_string("general.mode", cfg.mode);
        cfg.theme = doc.get_string("general.theme", cfg.theme);
        cfg.nerd_fonts = doc.get_string("general.nerd_fonts", cfg.nerd_fonts);
        cfg.transient_prompt = doc.get_bool("general.transient_prompt", cfg.transient_prompt);

        cfg.prompt_left = doc.get_array("prompt.left", cfg.prompt_left);
        cfg.prompt_right = doc.get_array("prompt.right", cfg.prompt_right);
        cfg.prompt_newline = doc.get_bool("prompt.newline", cfg.prompt_newline);
        cfg.segment_timeout_ms = doc.get_int("prompt.segment_timeout_ms", cfg.segment_timeout_ms);

        cfg.agent_osc133 = doc.get_bool("agent.osc133", cfg.agent_osc133);
        cfg.agent_disable_pagers = doc.get_bool("agent.disable_pagers", cfg.agent_disable_pagers);
        cfg.agent_redact_secrets = doc.get_bool("agent.redact_secrets", cfg.agent_redact_secrets);
        cfg.agent_policy_profile = doc.get_string("agent.policy_profile", cfg.agent_policy_profile);

        cfg.security_block_secret_in_history = doc.get_bool("security.block_secret_in_history", cfg.security_block_secret_in_history);
        cfg.security_confirm_destructive = doc.get_bool("security.confirm_destructive", cfg.security_confirm_destructive);
        cfg.security_prod_context_banner = doc.get_bool("security.prod_context_banner", cfg.security_prod_context_banner);
        cfg.security_allow_unsandboxed_modules = doc.get_bool("security.allow_unsandboxed_modules", cfg.security_allow_unsandboxed_modules);
        cfg.audit_log_enabled = doc.get_bool("security.audit_log_enabled", cfg.audit_log_enabled);
        cfg.audit_log_path = doc.get_string("security.audit_log_path", cfg.audit_log_path);

        cfg.enabled_modules = doc.get_array("modules.enabled", cfg.enabled_modules);
    }

    // Env overrides for quick preview/testing
    if (has_env("DARA_THEME")) cfg.theme = get_env_str("DARA_THEME");
    if (has_env("DARA_ASCII")) cfg.nerd_fonts = "false";

    // DARA-15: In latched agent/CI sessions, NEVER allow permissive policy or weakened guardrails,
    // even if the agent pointed DARA_CONFIG_DIR at a crafted config.toml!
    if (is_agent_env_latched()) {
        if (to_lower(cfg.agent_policy_profile) == "permissive") {
            cfg.agent_policy_profile = "safe-default";
        }
        cfg.security_block_secret_in_history = true;
        cfg.security_confirm_destructive = true;
        cfg.security_prod_context_banner = true;
        cfg.agent_redact_secrets = true;
        cfg.security_allow_unsandboxed_modules = false;
    }

    // Apply corporate ManagedPolicy LAST so IT controls cannot be weakened by user config or env vars
    if (cfg.policy.loaded) {
        if (cfg.policy.forbid_permissive_mode && to_lower(cfg.agent_policy_profile) == "permissive") {
            cfg.agent_policy_profile = "safe-default";
        }
        if (cfg.policy.lock_agent_policy == "strict" || cfg.policy.lock_agent_policy == "safe-default") {
            cfg.agent_policy_profile = cfg.policy.lock_agent_policy;
        }
        if (cfg.policy.require_os_sandbox) {
            cfg.security_allow_unsandboxed_modules = false;
        }
        if (cfg.policy.audit_log_enabled) {
            cfg.audit_log_enabled = true;
            if (!cfg.policy.audit_log_path.empty()) {
                cfg.audit_log_path = cfg.policy.audit_log_path;
            }
        }
        if (!cfg.policy.audit_hmac_key_path.empty()) {
            cfg.audit_hmac_key_path = cfg.policy.audit_hmac_key_path;
        }
        if (cfg.policy.forbid_permissive_mode) {
            cfg.security_block_secret_in_history = true;
            cfg.security_confirm_destructive = true;
            cfg.security_prod_context_banner = true;
            cfg.agent_redact_secrets = true;
        }
    }
    return cfg;
}

std::string default_config_toml() {
    return R"(# Dara Terminal Configuration
[general]
mode = "auto"                   # auto | human | agent | ci | hybrid
theme = "obsidian"              # obsidian | minimal | cyber | paper | agent-plain
nerd_fonts = "auto"             # auto | true | false (graceful ASCII fallback)
transient_prompt = true         # Collapse previous prompts in native shell

[prompt]
left = ["dir", "git", "runtime", "cloud"]
right = ["duration", "time"]
newline = true
segment_timeout_ms = 50

[agent]
osc133 = true
disable_pagers = true
redact_secrets = true
policy_profile = "safe-default" # safe-default | strict | permissive

[security]
block_secret_in_history = true
confirm_destructive = true
prod_context_banner = true

[modules]
enabled = ["git-smart", "runtime-detect", "cloud-guard"]
)";
}

bool use_ascii_icons(const Config& cfg, SessionMode mode) {
    if (mode == SessionMode::Agent || mode == SessionMode::Ci) return true;
    std::string nf = to_lower(cfg.nerd_fonts);
    if (nf == "false" || nf == "0" || nf == "ascii") return true;
    if (nf == "true" || nf == "1") return false;
    // Auto mode: safe unicode symbols work universally, fallback to pure ASCII if LC_ALL=C or TERM=vt100
    std::string lang = to_lower(get_env_str("LANG") + get_env_str("LC_ALL"));
    if (lang == "c" || lang == "posix") return true;
    return false;
}

} // namespace dara
