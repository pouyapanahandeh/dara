#pragma once

#include <string>
#include <vector>

namespace dara {

struct ManagedPolicy {
    bool loaded = false;
    bool system_managed = false; // true if loaded from root-owned /etc/dara or /Library/Application Support/Dara
    bool fail_closed_active = false;
    std::string fail_closed_error;
    std::string source_path;
    std::string org_name;

    std::string lock_agent_policy;           // "" (unlocked) | "safe-default" | "strict"
    bool forbid_permissive_mode = false;
    bool allow_third_party_modules = true;
    std::vector<std::string> allowed_modules;
    bool require_lockfile = false;
    bool require_os_sandbox = false;
    bool disable_web_playground = false;

    bool audit_log_enabled = false;
    std::string audit_log_path;
    std::string audit_hmac_key_path;         // DARA-23: optional external/root-owned HMAC key file

    std::vector<std::string> extra_denied_commands;
    std::vector<std::string> extra_prod_patterns;
};

ManagedPolicy load_managed_policy();
std::string managed_policy_to_json(const ManagedPolicy& p);

} // namespace dara
