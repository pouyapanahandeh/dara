#include "core/policy.hpp"
#include "common/toml.hpp"
#include "common/util.hpp"

#include <iostream>
#include <sstream>
#include <sys/stat.h>

namespace dara {

namespace {

// DARA-24: If a managed policy file exists but is unreadable, symlinked, insecurely owned/writable,
// or malformed, fail CLOSED into the strictest enterprise security posture.
ManagedPolicy make_fail_closed_policy(const std::string& path, bool sys_managed, const std::string& reason) {
    ManagedPolicy p;
    p.loaded = true;
    p.system_managed = sys_managed;
    p.fail_closed_active = true;
    p.fail_closed_error = reason;
    p.source_path = path;
    p.org_name = "FAIL-CLOSED POLICY";
    p.lock_agent_policy = "strict";
    p.forbid_permissive_mode = true;
    p.allow_third_party_modules = false;
    p.require_lockfile = true;
    p.require_os_sandbox = true;
    p.disable_web_playground = true;
    p.audit_log_enabled = true;
    return p;
}

bool looks_like_valid_policy_toml(const std::string& raw) {
    std::istringstream iss(raw);
    std::string line;
    bool saw_key_or_section = false;
    while (std::getline(iss, line)) {
        std::string t = trim(line);
        if (t.empty() || t[0] == '#') continue;
        if (t.front() == '[') {
            if (t.back() != ']' || t.size() < 3) return false;
            saw_key_or_section = true;
            continue;
        }
        auto eq = t.find('=');
        if (eq == std::string::npos || eq == 0) return false;
        saw_key_or_section = true;
    }
    return saw_key_or_section;
}

} // namespace

ManagedPolicy load_managed_policy() {
    ManagedPolicy p;

    // 1. Check root-owned system MDM/IT policy locations FIRST (cannot be overridden by user env vars!)
    std::vector<std::string> sys_paths = {
#if defined(__APPLE__)
        "/Library/Application Support/Dara/policy.toml",
#endif
        "/etc/dara/policy.toml"
    };

    std::string chosen;
    bool is_system = false;
    for (const auto& sp : sys_paths) {
        struct stat st {};
        if (lstat(sp.c_str(), &st) == 0) {
            chosen = sp;
            is_system = true;
            if (S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode)) {
                return make_fail_closed_policy(sp, true, "system policy path must be a regular non-symlink file");
            }
            if (st.st_uid != 0) {
                return make_fail_closed_policy(sp, true, "system policy file is not owned by root (uid 0)");
            }
            if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
                return make_fail_closed_policy(sp, true, "system policy file has group/world write permissions");
            }
            break;
        }
    }

    // 2. Only allow DARA_POLICY_PATH when NO system policy exists (for CI & staging tests)
    if (chosen.empty() && has_env("DARA_POLICY_PATH")) {
        std::string env_p = expand_home(get_env_str("DARA_POLICY_PATH"));
        struct stat st {};
        if (lstat(env_p.c_str(), &st) == 0) {
            chosen = env_p;
            is_system = false;
            if (S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode)) {
                return make_fail_closed_policy(env_p, false, "policy path must be a regular non-symlink file");
            }
        }
    }

    if (chosen.empty()) return p;

    auto raw_txt = read_file_text(chosen);
    if (!raw_txt) {
        return make_fail_closed_policy(chosen, is_system, "policy file exists but cannot be read (check permissions)");
    }
    if (!looks_like_valid_policy_toml(*raw_txt)) {
        return make_fail_closed_policy(chosen, is_system, "policy file is empty or contains malformed TOML");
    }

    TomlDoc doc;
    if (!doc.load_file(chosen)) {
        return make_fail_closed_policy(chosen, is_system, "failed to parse managed policy file");
    }

    p.loaded = true;
    p.system_managed = is_system;
    p.source_path = chosen;
    p.org_name = sanitize_terminal_text(doc.get_string("policy.org_name", ""));
    p.lock_agent_policy = to_lower(trim(doc.get_string("policy.lock_agent_policy", "")));
    p.forbid_permissive_mode = doc.get_bool("policy.forbid_permissive_mode", false);
    p.allow_third_party_modules = doc.get_bool("policy.allow_third_party_modules", true);
    p.allowed_modules = doc.get_array("policy.allowed_modules");
    p.require_lockfile = doc.get_bool("policy.require_lockfile", false);
    p.require_os_sandbox = doc.get_bool("policy.require_os_sandbox", false);
    p.disable_web_playground = doc.get_bool("policy.disable_web_playground", false);

    p.audit_log_enabled = doc.get_bool("policy.audit_log_enabled", false);
    p.audit_log_path = doc.get_string("policy.audit_log_path", "");
    p.audit_hmac_key_path = doc.get_string("policy.audit_hmac_key_path", "");

    p.extra_denied_commands = doc.get_array("policy.extra_denied_commands");
    p.extra_prod_patterns = doc.get_array("policy.extra_prod_patterns");
    return p;
}

std::string managed_policy_to_json(const ManagedPolicy& p) {
    auto arr_json = [](const std::vector<std::string>& v) {
        std::ostringstream s;
        s << "[";
        for (size_t i = 0; i < v.size(); ++i) {
            if (i > 0) s << ",";
            s << "\"" << json_escape(v[i]) << "\"";
        }
        s << "]";
        return s.str();
    };

    std::ostringstream o;
    o << "{"
      << "\"loaded\":" << (p.loaded ? "true" : "false") << ","
      << "\"system_managed\":" << (p.system_managed ? "true" : "false") << ","
      << "\"fail_closed_active\":" << (p.fail_closed_active ? "true" : "false") << ","
      << "\"fail_closed_error\":\"" << json_escape(p.fail_closed_error) << "\","
      << "\"source_path\":\"" << json_escape(p.source_path) << "\","
      << "\"org_name\":\"" << json_escape(p.org_name) << "\","
      << "\"lock_agent_policy\":\"" << json_escape(p.lock_agent_policy) << "\","
      << "\"forbid_permissive_mode\":" << (p.forbid_permissive_mode ? "true" : "false") << ","
      << "\"allow_third_party_modules\":" << (p.allow_third_party_modules ? "true" : "false") << ","
      << "\"allowed_modules\":" << arr_json(p.allowed_modules) << ","
      << "\"require_lockfile\":" << (p.require_lockfile ? "true" : "false") << ","
      << "\"require_os_sandbox\":" << (p.require_os_sandbox ? "true" : "false") << ","
      << "\"disable_web_playground\":" << (p.disable_web_playground ? "true" : "false") << ","
      << "\"audit_log_enabled\":" << (p.audit_log_enabled ? "true" : "false") << ","
      << "\"audit_log_path\":\"" << json_escape(p.audit_log_path) << "\","
      << "\"audit_hmac_key_path\":\"" << json_escape(p.audit_hmac_key_path) << "\","
      << "\"extra_denied_commands\":" << arr_json(p.extra_denied_commands) << ","
      << "\"extra_prod_patterns\":" << arr_json(p.extra_prod_patterns)
      << "}";
    return o.str();
}

} // namespace dara
